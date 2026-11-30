using System.Security.Cryptography;
using GrapeTD.SecretChats;

namespace GrapeTD.Client;

/// <summary>
/// Read-only stream that AES-256-IGE encrypts a known-length content stream into the ciphertext layout
/// expected by secret chat uploads: whole 16-byte blocks plus one padded final block when needed.
/// </summary>
/// <remarks>
/// The stream is not seekable, so an interrupted upload cannot be resumed from a part checkpoint; the
/// caller must upload the file again from the start. Nothing is buffered on disk.
/// </remarks>
internal sealed class SecretFileEncryptingStream : Stream
{
    private const int BufferSize = 64 * 1024;

    private readonly Stream _source;
    private readonly long _length;
    private readonly long _ciphertextLength;
    private readonly SecretFileEncryptor _encryptor;
    private readonly byte[] _plain = new byte[BufferSize + 16];
    private readonly byte[] _output = new byte[BufferSize];
    private int _plainStart;
    private int _plainEnd;
    private int _outputStart;
    private int _outputEnd;
    private long _plainConsumed;
    private long _ciphertextProduced;
    private bool _eof;
    private bool _finished;
    private bool _completed;
    private bool _disposed;

    internal SecretFileEncryptingStream(Stream source, long plaintextLength, SecretFileKey fileKey)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(plaintextLength);
        ArgumentNullException.ThrowIfNull(fileKey);
        _source = source;
        _length = plaintextLength;
        _ciphertextLength = SecretFileFormat.EncryptedLength(plaintextLength);
        _encryptor = SecretFileCryptor.CreateEncryptor(fileKey);
    }

    /// <summary>Ciphertext length, including the padded final block.</summary>
    public override long Length => _ciphertextLength;

    /// <summary>Number of ciphertext bytes already returned by the stream.</summary>
    public override long Position
    {
        get => _ciphertextProduced;
        set => throw new NotSupportedException("The encrypted stream is not seekable.");
    }

    public override bool CanRead => !_disposed;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    /// <summary>Verifies that the whole file was read and encrypted exactly once.</summary>
    internal void Complete()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_completed)
            return;
        long observed = _plainConsumed + (_plainEnd - _plainStart);
        if (observed < _length)
            throw new InvalidDataException("The content stream ended before the declared length.");
        if (observed > _length)
            throw new InvalidDataException("The content stream contains more data than the declared length.");
        if (_ciphertextProduced != _ciphertextLength)
            throw new InvalidDataException("The encrypted stream length does not match the padded content length.");
        _completed = true;
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (buffer.Length == 0)
            return 0;
        if (!Fill())
            return 0;
        int count = Math.Min(buffer.Length, _outputEnd - _outputStart);
        _output.AsSpan(_outputStart, count).CopyTo(buffer);
        _outputStart += count;
        return count;
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (buffer.Length == 0)
            return 0;
        if (!await FillAsync(cancellationToken).ConfigureAwait(false))
            return 0;
        int count = Math.Min(buffer.Length, _outputEnd - _outputStart);
        _output.AsSpan(_outputStart, count).CopyTo(buffer.Span);
        _outputStart += count;
        return count;
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) =>
        throw new NotSupportedException("The encrypted stream is not seekable.");

    public override void SetLength(long value) =>
        throw new NotSupportedException("The encrypted stream has a fixed length.");

    public override void Write(byte[] buffer, int offset, int count) =>
        throw new NotSupportedException("The encrypted stream is read-only.");

    public override void Write(ReadOnlySpan<byte> buffer) =>
        throw new NotSupportedException("The encrypted stream is read-only.");

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _encryptor.Dispose();
            CryptographicOperations.ZeroMemory(_plain);
        }
        _disposed = true;
        base.Dispose(disposing);
    }

    private bool Fill() => FillCoreAsync(default).AsTask().GetAwaiter().GetResult();

    private async ValueTask<bool> FillAsync(CancellationToken cancellationToken) =>
        await FillCoreAsync(cancellationToken).ConfigureAwait(false);

    private async ValueTask<bool> FillCoreAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            if (_outputStart < _outputEnd)
                return true;
            _outputStart = 0;
            _outputEnd = 0;
            if (_finished)
                return false;
            int available = _plainEnd - _plainStart;
            int allowed = (int)Math.Min(available, _length - _plainConsumed);
            int whole = allowed & ~15;
            if (whole > 0)
            {
                int count = Math.Min(whole, _output.Length) & ~15;
                _encryptor.Transform(_plain.AsSpan(_plainStart, count), _output.AsSpan(0, count));
                _plainStart += count;
                _plainConsumed += count;
                _ciphertextProduced += count;
                _outputEnd = count;
                return true;
            }
            if (_eof)
            {
                if (_plainConsumed + available != _length)
                    throw new InvalidDataException("The content stream ended before the declared length.");
                if (available > 0)
                {
                    _encryptor.Finish(_plain.AsSpan(_plainStart, available)).CopyTo(_output, 0);
                    _plainConsumed += available;
                    _plainStart = _plainEnd;
                    _ciphertextProduced += 16;
                    _outputEnd = 16;
                }
                _finished = true;
                return _outputEnd > 0;
            }
            if (_plainStart > 0)
            {
                Buffer.BlockCopy(_plain, _plainStart, _plain, 0, available);
                _plainStart = 0;
                _plainEnd = available;
            }
            long observed = _plainConsumed + (_plainEnd - _plainStart);
            if (observed >= _length)
            {
                _eof = true;
                continue;
            }
            int want = (int)Math.Min(_plain.Length - _plainEnd, _length - observed);
            int read = await _source.ReadAsync(_plain.AsMemory(_plainEnd, want), cancellationToken)
                .ConfigureAwait(false);
            if (read == 0)
                _eof = true;
            else
                _plainEnd += read;
        }
    }
}

/// <summary>
/// Write-only stream that AES-256-IGE decrypts the ciphertext returned by a secret chat file download,
/// forwarding exactly the plaintext bytes to the destination and discarding the final random padding.
/// </summary>
/// <remarks>
/// Ciphertext may arrive in arbitrary chunk sizes. A failed download leaves a plaintext prefix in the
/// destination; the caller must discard that destination rather than trust it.
/// </remarks>
internal sealed class SecretFileDecryptingStream : Stream
{
    private const int ScratchSize = 64 * 1024;

    private readonly Stream _destination;
    private readonly long _ciphertextLength;
    private readonly long _plaintextLength;
    private readonly SecretFileDecryptor _decryptor;
    private readonly byte[] _tail = new byte[16];
    private readonly byte[] _scratch = new byte[ScratchSize];
    private int _tailLength;
    private long _received;
    private long _decrypted;
    private long _written;
    private bool _completed;
    private bool _disposed;

    internal SecretFileDecryptingStream(Stream destination, long ciphertextLength, long plaintextLength,
        SecretFileKey fileKey)
    {
        ArgumentNullException.ThrowIfNull(destination);
        if (!destination.CanWrite)
            throw new ArgumentException("The destination stream must be writable.", nameof(destination));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(ciphertextLength);
        if (ciphertextLength % 16 != 0)
            throw new ArgumentOutOfRangeException(nameof(ciphertextLength), ciphertextLength,
                "The encrypted file length must be a whole number of 16-byte blocks.");
        if (plaintextLength <= 0 || plaintextLength > ciphertextLength || ciphertextLength - plaintextLength >= 16)
            throw new ArgumentOutOfRangeException(nameof(plaintextLength), plaintextLength,
                "The plaintext length must be within the final ciphertext block.");
        _destination = destination;
        _ciphertextLength = ciphertextLength;
        _plaintextLength = plaintextLength;
        _decryptor = SecretFileCryptor.CreateDecryptor(fileKey);
    }

    public override bool CanRead => false;

    public override bool CanSeek => false;

    public override bool CanWrite => !_disposed && !_completed;

    public override long Length => _plaintextLength;

    /// <summary>Plaintext bytes already written to the destination.</summary>
    public override long Position
    {
        get => _written;
        set => throw new NotSupportedException("The decrypting stream is not seekable.");
    }

    /// <summary>Verifies that the ciphertext was complete and that exactly the declared plaintext was written.</summary>
    internal long Complete()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_completed)
            return _written;
        if (_received != _ciphertextLength)
            throw new InvalidDataException(
                $"The encrypted file ended after {_received} of {_ciphertextLength} bytes.");
        if (_tailLength != 0)
            throw new InvalidDataException("The encrypted file ended in the middle of a block.");
        if (_decrypted != _ciphertextLength)
            throw new InvalidDataException("The encrypted file was not fully decrypted.");
        if (_written != _plaintextLength)
            throw new InvalidDataException("The decrypted file length does not match the declared plaintext length.");
        _completed = true;
        return _written;
    }

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteCoreAsync(buffer.AsMemory(offset, count), default).AsTask().GetAwaiter().GetResult();

    public override void Write(ReadOnlySpan<byte> buffer) =>
        WriteCoreAsync(buffer.ToArray(), default).AsTask().GetAwaiter().GetResult();

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer,
        CancellationToken cancellationToken = default) =>
        WriteCoreAsync(buffer, cancellationToken);

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) =>
        throw new NotSupportedException("The decrypting stream is write-only.");

    public override int Read(Span<byte> buffer) =>
        throw new NotSupportedException("The decrypting stream is write-only.");

    public override long Seek(long offset, SeekOrigin origin) =>
        throw new NotSupportedException("The decrypting stream is not seekable.");

    public override void SetLength(long value) =>
        throw new NotSupportedException("The decrypting stream has a fixed length.");

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _decryptor.Dispose();
            CryptographicOperations.ZeroMemory(_tail);
            CryptographicOperations.ZeroMemory(_scratch);
        }
        _disposed = true;
        base.Dispose(disposing);
    }

    private async ValueTask WriteCoreAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_completed)
            throw new InvalidOperationException("The encrypted stream is already complete.");
        if (buffer.Length == 0)
            return;
        if (buffer.Length > _ciphertextLength - _received)
            throw new InvalidDataException("Telegram returned more encrypted bytes than the declared file size.");
        _received += buffer.Length;

        int offset = 0;
        if (_tailLength > 0)
        {
            int take = Math.Min(16 - _tailLength, buffer.Length);
            buffer.Span[..take].CopyTo(_tail.AsSpan(_tailLength));
            _tailLength += take;
            offset += take;
            if (_tailLength == 16)
            {
                await DecryptAsync(_tail, cancellationToken).ConfigureAwait(false);
                _tailLength = 0;
            }
        }
        int remaining = buffer.Length - offset;
        if (remaining >= 16)
        {
            int whole = remaining & ~15;
            await DecryptAsync(buffer.Slice(offset, whole), cancellationToken).ConfigureAwait(false);
            offset += whole;
        }
        int rest = buffer.Length - offset;
        if (rest > 0)
        {
            buffer.Span.Slice(offset, rest).CopyTo(_tail);
            _tailLength = rest;
        }
    }

    private async ValueTask DecryptAsync(ReadOnlyMemory<byte> ciphertext, CancellationToken cancellationToken)
    {
        while (ciphertext.Length > 0)
        {
            int count = Math.Min(ciphertext.Length, _scratch.Length) & ~15;
            _decryptor.Transform(ciphertext.Span[..count], _scratch.AsSpan(0, count));
            long safe = Math.Clamp(_plaintextLength - _decrypted, 0, count);
            if (safe > 0)
            {
                await _destination.WriteAsync(_scratch.AsMemory(0, (int)safe), cancellationToken)
                    .ConfigureAwait(false);
                _written += safe;
            }
            _decrypted += count;
            ciphertext = ciphertext[count..];
        }
    }
}
