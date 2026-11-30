using System.Security.Cryptography;
using GrapeTD.Api.Schema;
using GrapeTD.MtProto;

namespace GrapeTD.Client;

/// <summary>
/// One QR login attempt. Telegram sends <c>updateLoginToken</c> when a user scans and confirms the
/// displayed code; <see cref="WaitForAcceptanceAsync"/> waits for that signal and then re-exports the
/// token, which yields the authorization, a cloud password request, or a fresh token after expiry.
/// </summary>
/// <remarks>
/// The flow subscribes to <see cref="RawAccountClient.AuthorizationUpdateReceived"/> for its whole
/// lifetime; dispose it when the QR screen closes. It does not own a timer: refresh the token yourself
/// when <see cref="QrLoginTokenIssued.Token"/> reaches <see cref="AuthLoginToken.Expires"/>. The flow
/// expects one logical caller; do not run <see cref="RefreshAsync"/> and
/// <see cref="WaitForAcceptanceAsync"/> concurrently.
/// </remarks>
public sealed class QrLoginFlow : IAsyncDisposable
{
    private readonly TelegramClient _client;
    private readonly Lock _gate = new();
    private TaskCompletionSource _accepted = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private SignInResult _current = null!;
    private bool _disposed;

    internal QrLoginFlow(TelegramClient client)
    {
        _client = client;
        client.Raw.AuthorizationUpdateReceived += OnUpdate;
    }

    /// <summary>The latest typed step; starts as <see cref="QrLoginTokenIssued"/>.</summary>
    public SignInResult Current
    {
        get
        {
            lock (_gate)
                return _current;
        }
    }

    /// <summary>Exports a fresh token and replaces the previous one in <see cref="Current"/>.</summary>
    public async ValueTask<SignInResult> RefreshAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _accepted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        var result = await _client.ExportQrLoginTokenAsync(timeout: timeout, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        lock (_gate)
        {
            if (!_disposed)
                _current = result;
        }
        return result;
    }

    /// <summary>
    /// Waits for the current code to be scanned and confirmed, then refreshes the token. A timeout means
    /// nobody confirmed it; the current step is unchanged.
    /// </summary>
    /// <exception cref="TimeoutException">No acceptance update arrived before <paramref name="timeout"/>.</exception>
    /// <exception cref="InvalidOperationException">The flow is not displaying a QR token.</exception>
    public async ValueTask<SignInResult> WaitForAcceptanceAsync(TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        if (timeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(timeout));
        Task accepted;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_current is not QrLoginTokenIssued)
                throw new InvalidOperationException("The QR login is not displaying a token.");
            accepted = _accepted.Task;
        }
        using var deadline = new CancellationTokenSource(timeout, _client.Raw.TimeProvider);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token, cancellationToken);
        try
        {
            await accepted.WaitAsync(stop.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("The QR login code was not confirmed before the deadline.");
        }
        return await RefreshAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Submits the cloud password requested by <see cref="QrLoginPasswordRequired"/>.</summary>
    /// <exception cref="InvalidOperationException">The flow is not waiting for a cloud password.</exception>
    public async ValueTask<SignInResult> SubmitPasswordAsync(ReadOnlyMemory<char> password,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        QrLoginPasswordRequired required;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_current is not QrLoginPasswordRequired value)
                throw new InvalidOperationException("The QR login is not waiting for a cloud password.");
            required = value;
        }
        var result = await _client.SubmitQrLoginPasswordAsync(password, required.LoginDcId, timeout, cancellationToken)
            .ConfigureAwait(false);
        lock (_gate)
        {
            if (!_disposed)
                _current = result;
        }
        return result;
    }

    public ValueTask DisposeAsync()
    {
        lock (_gate)
        {
            if (_disposed)
                return ValueTask.CompletedTask;
            _disposed = true;
        }
        _client.Raw.AuthorizationUpdateReceived -= OnUpdate;
        return ValueTask.CompletedTask;
    }

    private void OnUpdate(UpdateBase update)
    {
        if (update is not UpdateLoginToken)
            return;
        TaskCompletionSource signal;
        lock (_gate)
        {
            if (_disposed)
                return;
            signal = _accepted;
        }
        signal.TrySetResult();
    }
}

public sealed partial class TelegramClient
{
    /// <summary>Starts a QR login and returns a flow whose current step is the first token to display.</summary>
    public async ValueTask<QrLoginFlow> StartQrLoginAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var flow = new QrLoginFlow(this);
        try
        {
            await flow.RefreshAsync(timeout, cancellationToken).ConfigureAwait(false);
            return flow;
        }
        catch
        {
            await flow.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// Exports a QR login token on the current DC. A server migration is imported on the target DC, and
    /// an accepted token yields <see cref="SignedIn"/> or <see cref="QrLoginPasswordRequired"/>.
    /// </summary>
    public async ValueTask<SignInResult> ExportQrLoginTokenAsync(IReadOnlyList<long>? exceptIds = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var budget = Raw.CreateBudget(timeout);
        var profile = Raw.Profile;
        AuthLoginTokenBase token;
        try
        {
            token = await Raw.InvokeFacadeAsync(new AuthExportLoginToken
            {
                ApiId = profile.ApiId,
                ApiHash = profile.ApiHash,
                ExceptIds = exceptIds is null ? [] : [.. exceptIds],
            }, budget.Remaining(), unknownRetries: 1, cancellationToken).ConfigureAwait(false);
        }
        catch (RpcErrorException error) when (error.ErrorType == "SESSION_PASSWORD_NEEDED")
        {
            return new QrLoginPasswordRequired(Raw.HomeDcId);
        }
        return await CompleteQrLoginAsync(token, Raw.HomeDcId, budget, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Imports a QR login token on an explicit DC, for example after <c>loginTokenMigrateTo</c>.</summary>
    public async ValueTask<SignInResult> ImportQrLoginTokenAsync(int dcId, ReadOnlyMemory<byte> token,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(dcId);
        if (token.IsEmpty || token.Length > AuthorizationProjection.MaxQrTokenBytes)
            throw new ArgumentException($"A QR login token must be 1..{AuthorizationProjection.MaxQrTokenBytes} bytes.", nameof(token));
        var budget = Raw.CreateBudget(timeout);
        byte[] copy = token.ToArray();
        try
        {
            AuthLoginTokenBase imported;
            try
            {
                imported = await Raw.InvokeOnLoginDcAsync(new AuthImportLoginToken { Token = copy }, dcId,
                    budget.Remaining(), unknownRetries: 0, cancellationToken).ConfigureAwait(false);
            }
            catch (RpcErrorException error) when (error.ErrorType == "SESSION_PASSWORD_NEEDED")
            {
                return new QrLoginPasswordRequired(dcId);
            }
            return await CompleteQrLoginAsync(imported, dcId, budget, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    /// <summary>Submits the cloud password for a QR login on the DC that established it.</summary>
    public ValueTask<SignInResult> SubmitQrLoginPasswordAsync(ReadOnlyMemory<char> password, int loginDcId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(loginDcId);
        return CheckCloudPasswordAsync(password, loginDcId, timeout, cancellationToken);
    }

    /// <summary>Accepts a scanned <c>tg://login?token=</c> URL on this already authorized account.</summary>
    public async ValueTask<Authorization> AcceptQrLoginAsync(string loginUrl, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(loginUrl);
        byte[] token = AuthorizationProjection.DecodeQrLoginUrl(loginUrl);
        try
        {
            return await AcceptQrLoginTokenAsync(token, timeout, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(token);
        }
    }

    /// <summary>Accepts a scanned QR login token on this already authorized account.</summary>
    public async ValueTask<Authorization> AcceptQrLoginTokenAsync(ReadOnlyMemory<byte> token,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (token.IsEmpty || token.Length > AuthorizationProjection.MaxQrTokenBytes)
            throw new ArgumentException($"A QR login token must be 1..{AuthorizationProjection.MaxQrTokenBytes} bytes.", nameof(token));
        byte[] copy = token.ToArray();
        try
        {
            return await Raw.InvokeFacadeAsync(new AuthAcceptLoginToken { Token = copy }, timeout,
                unknownRetries: 0, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    private async ValueTask<SignInResult> CompleteQrLoginAsync(AuthLoginTokenBase token, int dcId,
        RpcBudget budget, CancellationToken cancellationToken)
    {
        for (int hop = 0; hop < 2; ++hop)
        {
            switch (token)
            {
                case AuthLoginToken issued:
                    return new QrLoginTokenIssued(issued, AuthorizationProjection.BuildQrLoginUrl(issued.Token));
                case AuthLoginTokenSuccess success:
                    if (success.Authorization is AuthAuthorization)
                        Raw.AdoptHomeDc(dcId);
                    return AuthorizationProjection.SignInFrom(success.Authorization);
                case AuthLoginTokenMigrateTo migrate:
                    dcId = migrate.DcId;
                    try
                    {
                        token = await Raw.InvokeOnLoginDcAsync(new AuthImportLoginToken { Token = migrate.Token },
                            dcId, budget.Remaining(), unknownRetries: 0, cancellationToken).ConfigureAwait(false);
                    }
                    catch (RpcErrorException error) when (error.ErrorType == "SESSION_PASSWORD_NEEDED")
                    {
                        return new QrLoginPasswordRequired(dcId);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(migrate.Token);
                    }
                    break;
            }
        }
        throw new InvalidDataException("Telegram requested more than two QR authorization migrations.");
    }
}
