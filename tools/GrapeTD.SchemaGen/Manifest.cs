using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace GrapeTD.SchemaGen;

internal sealed class SchemaInput
{
    public SchemaInput(string name, string path, string upstreamPath, long size, string sha256, string gitBlobSha1, byte[] bytes)
    {
        Name = name;
        Path = path;
        UpstreamPath = upstreamPath;
        Size = size;
        Sha256 = sha256;
        GitBlobSha1 = gitBlobSha1;
        Bytes = bytes;
    }

    public string Name { get; }
    public string Path { get; }
    public string UpstreamPath { get; }
    public long Size { get; }
    public string Sha256 { get; }
    public string GitBlobSha1 { get; }
    public byte[] Bytes { get; }
    public string Text => Encoding.UTF8.GetString(Bytes);
}

/// <summary>Pinned schema provenance, verified before any generation.</summary>
internal sealed class Manifest
{
    private Manifest(int layer, string repository, string tag, string commit, string? licenseFile,
        IReadOnlyList<SchemaInput> schemas, string apiBlobSha1)
    {
        Layer = layer;
        Repository = repository;
        Tag = tag;
        Commit = commit;
        LicenseFile = licenseFile;
        Schemas = schemas;
        ApiBlobSha1 = apiBlobSha1;
    }

    public int Layer { get; }
    public string Repository { get; }
    public string Tag { get; }
    public string Commit { get; }
    public string? LicenseFile { get; }
    public IReadOnlyList<SchemaInput> Schemas { get; }
    public string ApiBlobSha1 { get; }

    public SchemaInput Api => RequireSchema("api");
    public SchemaInput MtProto => RequireSchema("mtproto");

    public static Manifest Load(string root)
    {
        string manifestPath = Path.Combine(root, "schemas", "manifest.json");
        if (!File.Exists(manifestPath))
            throw new SchemaException($"Missing schema manifest '{manifestPath}'.");
        using JsonDocument document = JsonDocument.Parse(File.ReadAllBytes(manifestPath));
        JsonElement rootElement = document.RootElement;
        if (rootElement.ValueKind != JsonValueKind.Object)
            throw new SchemaException("schemas/manifest.json must contain an object.");

        int layer = RequireInt(rootElement, "layer", "manifest");
        if (layer <= 0)
            throw new SchemaException("manifest layer must be positive.");
        JsonElement upstream = RequireProperty(rootElement, "upstream", "manifest");
        string repository = RequireString(upstream, "repository", "manifest.upstream");
        string tag = RequireString(upstream, "tag", "manifest.upstream");
        string commit = RequireString(upstream, "commit", "manifest.upstream");
        string? licenseFile = upstream.TryGetProperty("licenseFile", out JsonElement licenseElement)
            ? RequireString(upstream, "licenseFile", "manifest.upstream")
            : null;
        if (commit.Length != 40 || !IsHex(commit))
            throw new SchemaException("manifest.upstream.commit must be a 40-digit hexadecimal commit.");
        if (licenseFile is not null)
        {
            string licensePath = ResolveUnderRoot(root, licenseFile);
            if (!File.Exists(licensePath))
                throw new SchemaException($"Missing upstream license file '{licenseFile}'.");
        }

        JsonElement evidence = RequireProperty(rootElement, "layerEvidence", "manifest");
        string apiBlobSha1 = RequireString(evidence, "apiBlobSha1", "manifest.layerEvidence");

        JsonElement schemaArray = RequireProperty(rootElement, "schemas", "manifest");
        if (schemaArray.ValueKind != JsonValueKind.Array)
            throw new SchemaException("manifest.schemas must be an array.");
        var schemas = new List<SchemaInput>();
        foreach (JsonElement item in schemaArray.EnumerateArray())
        {
            string name = RequireString(item, "name", "manifest.schemas[]");
            string path = RequireString(item, "path", "manifest.schemas[]");
            string upstreamPath = RequireString(item, "upstreamPath", "manifest.schemas[]");
            long size = RequireLong(item, "size", $"manifest.schemas[{name}]");
            string sha256 = RequireString(item, "sha256", $"manifest.schemas[{name}]");
            string gitBlobSha1 = RequireString(item, "gitBlobSha1", $"manifest.schemas[{name}]");
            string fullPath = ResolveUnderRoot(root, path);
            if (!File.Exists(fullPath))
                throw new SchemaException($"Missing pinned schema '{path}'.");
            byte[] bytes = File.ReadAllBytes(fullPath);
            if (bytes.LongLength != size)
                throw new SchemaException($"'{path}' is {bytes.LongLength} bytes, manifest pins {size}.");
            string actualSha256 = Convert.ToHexString(SHA256.HashData(bytes));
            if (!string.Equals(actualSha256, sha256, StringComparison.OrdinalIgnoreCase))
                throw new SchemaException($"'{path}' SHA-256 is {actualSha256}, manifest pins {sha256}.");
            string actualBlob = GitBlobSha1(bytes);
            if (!string.Equals(actualBlob, gitBlobSha1, StringComparison.OrdinalIgnoreCase))
                throw new SchemaException($"'{path}' git blob SHA-1 is {actualBlob}, manifest pins {gitBlobSha1}.");
            schemas.Add(new SchemaInput(name, path, upstreamPath, size, sha256, gitBlobSha1, bytes));
        }

        if (schemas.Count(schema => schema.Name == "api") != 1)
            throw new SchemaException("manifest must pin exactly one 'api' schema.");
        if (schemas.Count(schema => schema.Name == "mtproto") != 1)
            throw new SchemaException("manifest must pin exactly one 'mtproto' schema.");
        string apiBlob = schemas.First(schema => schema.Name == "api").GitBlobSha1;
        if (!string.Equals(apiBlob, apiBlobSha1, StringComparison.OrdinalIgnoreCase))
            throw new SchemaException(
                $"layer evidence blob {apiBlobSha1} does not match the pinned api.tl blob {apiBlob}.");

        return new Manifest(layer, repository, tag, commit, licenseFile, schemas, apiBlobSha1);
    }

    private SchemaInput RequireSchema(string name)
    {
        foreach (var schema in Schemas)
            if (schema.Name == name)
                return schema;
        throw new SchemaException($"manifest does not pin a '{name}' schema.");
    }

    private static string ResolveUnderRoot(string root, string relative)
    {
        if (Path.IsPathRooted(relative))
            throw new SchemaException($"Manifest path '{relative}' must be relative.");
        string fullRoot = Path.GetFullPath(root);
        string full = Path.GetFullPath(Path.Combine(fullRoot, relative));
        string prefix = fullRoot.EndsWith(Path.DirectorySeparatorChar)
            ? fullRoot
            : fullRoot + Path.DirectorySeparatorChar;
        if (!full.StartsWith(prefix, StringComparison.Ordinal))
            throw new SchemaException($"Manifest path '{relative}' escapes the repository root.");
        return full;
    }

    private static string GitBlobSha1(byte[] bytes)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
        hash.AppendData(Encoding.ASCII.GetBytes($"blob {bytes.Length}\0"));
        hash.AppendData(bytes);
        return Convert.ToHexString(hash.GetHashAndReset());
    }

    private static JsonElement RequireProperty(JsonElement element, string name, string context)
    {
        if (!element.TryGetProperty(name, out JsonElement value))
            throw new SchemaException($"{context}: missing '{name}'.");
        return value;
    }

    private static string RequireString(JsonElement element, string name, string context)
    {
        JsonElement value = RequireProperty(element, name, context);
        if (value.ValueKind != JsonValueKind.String)
            throw new SchemaException($"{context}: '{name}' must be a string.");
        string text = value.GetString()!;
        if (text.Length == 0 || text.Contains('\n') || text.Contains('\r'))
            throw new SchemaException($"{context}: '{name}' must be a non-empty single-line string.");
        return text;
    }

    private static int RequireInt(JsonElement element, string name, string context)
    {
        JsonElement value = RequireProperty(element, name, context);
        if (!value.TryGetInt32(out int number))
            throw new SchemaException($"{context}: '{name}' must be an integer.");
        return number;
    }

    private static long RequireLong(JsonElement element, string name, string context)
    {
        JsonElement value = RequireProperty(element, name, context);
        if (!value.TryGetInt64(out long number))
            throw new SchemaException($"{context}: '{name}' must be an integer.");
        return number;
    }

    private static bool IsHex(string text)
    {
        foreach (char character in text)
            if (!char.IsAsciiHexDigit(character))
                return false;
        return true;
    }

    public static string FormatId(uint id) => $"0x{id.ToString("X8", CultureInfo.InvariantCulture)}";
}
