using System.Globalization;

namespace GrapeTD.SchemaGen;

internal enum TlKind
{
    Int,
    Long,
    Double,
    String,
    Bytes,
    Bool,
    True,
    Vector,
    Named,
    Generic,
    Flags,
}

internal sealed class TlType
{
    private TlType(TlKind kind, string name, TlType? element)
    {
        Kind = kind;
        Name = name;
        Element = element;
    }

    public TlKind Kind { get; }
    public string Name { get; }
    public TlType? Element { get; }

    public static TlType Primitive(TlKind kind) => new(kind, kind.ToString(), null);
    public static TlType Named(string name) => new(TlKind.Named, name, null);
    public static TlType Generic(string name) => new(TlKind.Generic, name, null);
    public static TlType VectorOf(TlType element) => new(TlKind.Vector, "Vector", element);

    public override string ToString() => Kind switch
    {
        TlKind.Vector => $"Vector<{Element}>",
        TlKind.Flags => "#",
        TlKind.Generic => $"!{Name}",
        _ => Name,
    };
}

internal sealed class TlField(string name, TlType type, int? flagBit, int flagWord = 0)
{
    public string Name { get; } = name;
    public TlType Type { get; } = type;
    public int? FlagBit { get; } = flagBit;

    /// <summary>0 for <c>flags</c>, 1 for <c>flags2</c>.</summary>
    public int FlagWord { get; } = flagWord;
}

internal sealed class TlConstructor(string name, uint id, IReadOnlyList<TlField> fields, string result, bool manual,
    bool isFunction)
{
    public string Name { get; } = name;
    public uint Id { get; } = id;
    public IReadOnlyList<TlField> Fields { get; } = fields;
    public string Result { get; } = result;
    public bool Manual { get; } = manual;
    public bool IsFunction { get; } = isFunction;

    public TlField? Find(string fieldName)
    {
        foreach (var field in Fields)
            if (field.Name == fieldName)
                return field;
        return null;
    }
}

/// <summary>Parsed subset of a pinned TL schema file.</summary>
internal sealed class TlSchema
{
    private readonly Dictionary<string, TlConstructor> _byName;
    private readonly Dictionary<string, List<TlConstructor>> _byResult;
    private readonly List<TlConstructor> _constructors = [];
    private readonly List<TlConstructor> _data = [];
    private readonly List<TlConstructor> _functions = [];

    private TlSchema(string source, List<TlConstructor> constructors)
    {
        Source = source;
        _byName = new Dictionary<string, TlConstructor>(StringComparer.Ordinal);
        _byResult = new Dictionary<string, List<TlConstructor>>(StringComparer.Ordinal);
        foreach (var constructor in constructors)
        {
            _constructors.Add(constructor);
            (constructor.IsFunction ? _functions : _data).Add(constructor);
            if (_byName.TryGetValue(constructor.Name, out var existing))
            {
                if (existing.Id != constructor.Id)
                    throw new SchemaException(
                        $"{source}: constructor '{constructor.Name}' has both 0x{existing.Id:X8} and 0x{constructor.Id:X8}.");
                continue;
            }
            _byName.Add(constructor.Name, constructor);
            if (!_byResult.TryGetValue(constructor.Result, out var resultConstructors))
            {
                resultConstructors = [];
                _byResult.Add(constructor.Result, resultConstructors);
            }
            resultConstructors.Add(constructor);
        }
    }

    public string Source { get; }

    public IReadOnlyList<TlConstructor> Constructors => _constructors;

    public IReadOnlyList<TlConstructor> DataConstructors => _data;

    public IReadOnlyList<TlConstructor> Functions => _functions;

    public static TlSchema Parse(string text, string source)
    {
        var constructors = new List<TlConstructor>();
        bool functions = false;
        string[] lines = text.Split('\n');
        for (int index = 0; index < lines.Length; ++index)
        {
            string raw = lines[index].TrimEnd('\r');
            string trimmed = raw.Trim();
            if (trimmed.StartsWith("---functions---", StringComparison.Ordinal))
            {
                functions = true;
                continue;
            }
            if (trimmed.StartsWith("---types---", StringComparison.Ordinal))
            {
                functions = false;
                continue;
            }
            bool manual = trimmed.StartsWith("//", StringComparison.Ordinal);
            if (manual)
            {
                if (!raw.Contains("parsed manually", StringComparison.OrdinalIgnoreCase))
                    continue;
                trimmed = trimmed[2..].TrimStart();
            }
            if (trimmed.Length == 0)
                continue;
            int comment = trimmed.IndexOf("//", StringComparison.Ordinal);
            if (comment >= 0)
                trimmed = trimmed[..comment].TrimEnd();
            if (trimmed.Length == 0 || trimmed.StartsWith("---", StringComparison.Ordinal))
                continue;

            int semicolon = trimmed.LastIndexOf(';');
            if (semicolon < 0)
                continue;
            string declaration = trimmed[..semicolon];
            int equals = declaration.IndexOf('=');
            if (equals < 0)
                continue;

            string name;
            string fieldText;
            uint id;
            int hash = declaration.IndexOf('#');
            if (hash > 0)
            {
                name = declaration[..hash].Trim();
                string afterHash = declaration[(hash + 1)..equals];
                string[] tokens = afterHash.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (tokens.Length == 0 || !IsHexId(tokens[0]))
                    continue; // Core declarations such as "vector {t:Type} # [ t ] = Vector t;" carry no ID.
                id = uint.Parse(tokens[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                int idStart = afterHash.IndexOf(tokens[0], StringComparison.Ordinal) + tokens[0].Length;
                fieldText = afterHash[idStart..];
            }
            else if (manual)
            {
                // The pinned manual "message" declaration carries no constructor ID.
                int space = declaration.IndexOf(' ', StringComparison.Ordinal);
                if (space <= 0)
                    continue;
                name = declaration[..space].Trim();
                fieldText = declaration[(space + 1)..equals];
                id = 0;
            }
            else
            {
                continue;
            }
            if (!IsIdentifier(name))
                continue;

            var fields = new List<TlField>();
            foreach (string token in fieldText.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
            {
                if (token.StartsWith('{') && token.EndsWith('}'))
                    continue;
                if (!token.Contains(':', StringComparison.Ordinal))
                    continue; // Remaining tokens of the core vector declaration.
                fields.Add(ParseField(token, source, index + 1));
            }

            string result = declaration[(equals + 1)..].Trim();
            int resultEnd = result.IndexOf(' ');
            if (resultEnd >= 0)
                result = result[..resultEnd];
            constructors.Add(new TlConstructor(name, id, fields, result, manual, functions));
        }
        return new TlSchema(source, constructors);
    }

    public TlConstructor Require(string name)
    {
        if (_byName.TryGetValue(name, out var constructor))
            return constructor;
        throw new SchemaException($"{Source}: missing constructor '{name}'.");
    }

    public IReadOnlyList<TlConstructor> WithResult(string result)
    {
        return _byResult.TryGetValue(result, out var constructors) ? constructors : [];
    }

    private static TlField ParseField(string token, string source, int line)
    {
        int colon = token.IndexOf(':', StringComparison.Ordinal);
        if (colon <= 0)
            throw new SchemaException($"{source}:{line}: malformed field '{token}'.");
        string name = token[..colon];
        if (!IsIdentifier(name))
            throw new SchemaException($"{source}:{line}: malformed field name '{name}'.");
        string typeText = token[(colon + 1)..];
        int? flagBit = null;
        int flagWord = 0;
        if (typeText.StartsWith("flags.", StringComparison.Ordinal)
            || typeText.StartsWith("flags2.", StringComparison.Ordinal))
        {
            flagWord = typeText.StartsWith("flags2.", StringComparison.Ordinal) ? 1 : 0;
            string prefix = flagWord == 0 ? "flags." : "flags2.";
            int question = typeText.IndexOf('?');
            if (question < 0)
                throw new SchemaException($"{source}:{line}: conditional field '{token}' has no type.");
            string bitText = typeText[prefix.Length..question];
            if (!int.TryParse(bitText, NumberStyles.None, CultureInfo.InvariantCulture, out int bit) || bit is < 0 or > 31)
                throw new SchemaException($"{source}:{line}: invalid flag bit in '{token}'.");
            flagBit = bit;
            typeText = typeText[(question + 1)..];
        }
        var type = ParseType(typeText, source, line);
        if (type.Kind == TlKind.Flags && name == "flags2")
            flagWord = 1;
        return new TlField(name, type, flagBit, flagWord);
    }

    internal static TlType ParseTypeText(string text, string source) => ParseType(text, source, 0);

    private static TlType ParseType(string text, string source, int line)
    {
        if (text == "#")
            return TlType.Primitive(TlKind.Flags);
        if (text.StartsWith("Vector<", StringComparison.Ordinal) || text.StartsWith("vector<", StringComparison.Ordinal))
        {
            if (!text.EndsWith('>'))
                throw new SchemaException($"{source}:{line}: malformed vector type '{text}'.");
            return TlType.VectorOf(ParseType(text[7..^1], source, line));
        }
        if (text.StartsWith('!'))
            return TlType.Generic(text[1..]);
        return text switch
        {
            "int" => TlType.Primitive(TlKind.Int),
            "long" => TlType.Primitive(TlKind.Long),
            "double" => TlType.Primitive(TlKind.Double),
            "string" => TlType.Primitive(TlKind.String),
            "bytes" => TlType.Primitive(TlKind.Bytes),
            "Bool" => TlType.Primitive(TlKind.Bool),
            "true" => TlType.Primitive(TlKind.True),
            _ when IsIdentifier(text) => TlType.Named(text),
            _ => throw new SchemaException($"{source}:{line}: malformed type '{text}'."),
        };
    }

    private static bool IsHexId(string text)
    {
        if (text.Length is < 1 or > 8)
            return false;
        foreach (char character in text)
            if (!char.IsAsciiHexDigit(character))
                return false;
        return true;
    }

    private static bool IsIdentifier(string text)
    {
        if (text.Length == 0 || !(char.IsAsciiLetter(text[0]) || text[0] == '_'))
            return false;
        foreach (char character in text)
            if (!(char.IsAsciiLetterOrDigit(character) || character is '_' or '.'))
                return false;
        return true;
    }
}
