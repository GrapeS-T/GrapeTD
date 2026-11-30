using System.Globalization;
using System.Text;

namespace GrapeTD.SchemaGen;

internal static class ApiEmitter
{
    private const uint KnownBoolTrueId = 0x997275B5;
    private const uint KnownBoolFalseId = 0xBC799737;
    private const uint KnownVectorId = 0x1CB5C415;

    private static readonly string[] RequiredMethods =
    [
        "help.getConfig",
        "auth.sendCode",
        "auth.signIn",
        "auth.checkPassword",
        "auth.exportAuthorization",
        "auth.importAuthorization",
        "auth.exportLoginToken",
        "auth.importLoginToken",
        "account.getPassword",
        "messages.sendMessage",
        "messages.getHistory",
        "messages.getPeerDialogs",
        "updates.getState",
        "updates.getDifference",
        "updates.getChannelDifference",
        "contacts.resolveUsername",
    ];

    private static readonly string[] RequiredRoots =
    [
        "Config",
        "DcOption",
        "InputPeer",
        "Peer",
        "User",
        "Chat",
        "Update",
        "Updates",
        "auth.SentCode",
        "auth.Authorization",
        "account.Password",
        "InputCheckPasswordSRP",
        "messages.Messages",
        "messages.PeerDialogs",
        "updates.State",
        "updates.Difference",
        "updates.ChannelDifference",
        "contacts.ResolvedPeer",
    ];

    public static uint RequireVectorId(TlSchema api)
    {
        var vector = api.Require("vector");
        if (vector.Id != KnownVectorId)
            throw new SchemaException($"api vector constructor is {Manifest.FormatId(vector.Id)}, expected 0x1CB5C415.");
        return vector.Id;
    }

    public static string Emit(Manifest manifest, TlSchema api)
    {
        uint vectorId = RequireVectorId(api);
        var boolTrue = api.Require("boolTrue");
        var boolFalse = api.Require("boolFalse");
        if (boolTrue.Id != KnownBoolTrueId || boolFalse.Id != KnownBoolFalseId)
            throw new SchemaException("api Bool constructors differ from the TL boolTrue/boolFalse constants.");

        foreach (string method in RequiredMethods)
        {
            var function = api.Require(method);
            if (!function.IsFunction)
                throw new SchemaException($"'{method}' is not in the functions section.");
        }

        var model = ApiModel.Build(api);
        foreach (string root in RequiredRoots)
            model.RequireRoot(root);

        var sb = new StringBuilder(8_000_000);
        CodeText.Header(sb, manifest);
        CodeText.Line(sb, "using GrapeTD.Tl;");
        CodeText.Blank(sb);
        CodeText.Line(sb, "namespace GrapeTD.Api.Schema;");
        CodeText.Blank(sb);
        EmitApiCodec(sb, manifest, model);
        CodeText.Blank(sb);
        EmitApiVectors(sb, model, vectorId);
        foreach (var method in model.Methods)
        {
            CodeText.Blank(sb);
            EmitMethod(sb, model, method);
        }
        foreach (var root in model.Roots)
        {
            CodeText.Blank(sb);
            EmitRoot(sb, model, root);
        }
        return sb.ToString();
    }

    private static void EmitApiCodec(StringBuilder sb, Manifest manifest, ApiModel model)
    {
        string getConfig = CodeText.TypeName("help.getConfig");
        CodeText.Line(sb, "/// <summary>Typed API codec for the pinned layer and the bootstrap slice.</summary>");
        CodeText.Line(sb, "public static class ApiCodec");
        CodeText.Line(sb, "{");
        CodeText.Line(sb, "    /// <summary>API layer pinned by schemas/manifest.json.</summary>");
        CodeText.Line(sb, $"    public const int Layer = {manifest.Layer.ToString(CultureInfo.InvariantCulture)};");
        CodeText.Blank(sb);
        CodeText.Line(sb, "    /// <summary>Writes invokeWithLayer(initConnection(help.getConfig)) without proxy or params.</summary>");
        CodeText.Line(sb, "    public static byte[] WriteGetConfig(int apiId, string deviceModel, string systemVersion, string appVersion,");
        CodeText.Line(sb, "        string systemLangCode, string langPack, string langCode)");
        CodeText.Line(sb, $"        => ApiRpc.WriteInitialQuery<{getConfig}, Config>(new {getConfig}(), new ApiConnectionInit(apiId, deviceModel,");
        CodeText.Line(sb, "            systemVersion, appVersion, systemLangCode, langPack, langCode));");
        CodeText.Blank(sb);
        CodeText.Line(sb, "    /// <summary>Reads the boxed config result of help.getConfig and requires the whole body.</summary>");
        CodeText.Line(sb, "    public static Config ReadConfig(ReadOnlySpan<byte> body) => Config.Read(body);");
        CodeText.Line(sb, "}");
    }

    private static void EmitApiVectors(StringBuilder sb, ApiModel model, uint vectorId)
    {
        CodeText.Line(sb, "internal static class ApiVectors");
        CodeText.Line(sb, "{");
        bool first = true;
        foreach (var vector in model.Vectors)
        {
            if (!first)
                CodeText.Blank(sb);
            first = false;
            string element = ApiModel.ElementType(model, vector.Element);
            string array = element + "[]";
            CodeText.Line(sb, $"    internal static {array} ReadV{vector.Key}(ref TlReader reader, int depth)");
            CodeText.Line(sb, "    {");
            CodeText.Line(sb, $"        if (reader.ReadUInt32() != 0x{vectorId:X8}u)");
            CodeText.Line(sb, $"            throw new InvalidDataException(\"TL body does not contain a vector of {vector.Element}.\");");
            CodeText.Line(sb, $"        int count = reader.ReadCount({ElementMinSize(model, vector.Element)});");
            if (element.EndsWith("[]", StringComparison.Ordinal))
                CodeText.Line(sb, $"        var items = new {element[..^2]}[count][];");
            else
                CodeText.Line(sb, $"        var items = new {element}[count];");
            CodeText.Line(sb, "        for (int index = 0; index < count; ++index)");
            CodeText.Line(sb, $"            items[index] = {VectorElementRead(model, vector.Element)};");
            CodeText.Line(sb, "        return items;");
            CodeText.Line(sb, "    }");
            CodeText.Blank(sb);
            CodeText.Line(sb, $"    internal static int SizeV{vector.Key}({array} items)");
            CodeText.Line(sb, "    {");
            CodeText.Line(sb, "        int size = 8;");
            CodeText.Line(sb, "        for (int index = 0; index < items.Length; ++index)");
            CodeText.Line(sb, $"            size = checked(size + {VectorElementSize(model, vector.Element)});");
            CodeText.Line(sb, "        return size;");
            CodeText.Line(sb, "    }");
            CodeText.Blank(sb);
            CodeText.Line(sb, $"    internal static void WriteV{vector.Key}(ref TlWriter writer, {array} items)");
            CodeText.Line(sb, "    {");
            CodeText.Line(sb, $"        writer.WriteUInt32(0x{vectorId:X8}u);");
            CodeText.Line(sb, "        writer.WriteInt32(items.Length);");
            CodeText.Line(sb, "        for (int index = 0; index < items.Length; ++index)");
            CodeText.Line(sb, $"            {VectorElementWrite(vector.Element)}");
            CodeText.Line(sb, "    }");
        }
        CodeText.Line(sb, "}");
    }

    private static string VectorElementRead(ApiModel model, TlType element) => element.Kind switch
    {
        TlKind.Int => "reader.ReadInt32()",
        TlKind.Long => "reader.ReadInt64()",
        TlKind.String => "reader.ReadString()",
        TlKind.Bytes => "reader.ReadBytes()",
        TlKind.Named => $"{Global(model.RequireRoot(element.Name).ClassName)}.ReadValue(ref reader, depth)",
        _ => throw new SchemaException($"Unsupported vector element {element}."),
    };

    private static string VectorElementSize(ApiModel model, TlType element) => element.Kind switch
    {
        TlKind.Int => "4",
        TlKind.Long => "8",
        TlKind.String => "TlWriter.SizeOfString(items[index])",
        TlKind.Bytes => "TlWriter.SizeOfBytes(items[index].Length)",
        TlKind.Named => "items[index].EncodedSize()",
        _ => throw new SchemaException($"Unsupported vector element {element}."),
    };

    private static string VectorElementWrite(TlType element) => element.Kind switch
    {
        TlKind.Int => "writer.WriteInt32(items[index]);",
        TlKind.Long => "writer.WriteInt64(items[index]);",
        TlKind.String => "writer.WriteString(items[index]);",
        TlKind.Bytes => "writer.WriteBytes(items[index]);",
        TlKind.Named => "items[index].Encode(ref writer);",
        _ => throw new SchemaException($"Unsupported vector element {element}."),
    };

    private static int ElementMinSize(ApiModel model, TlType element) => element.Kind switch
    {
        TlKind.Int => 4,
        TlKind.Long => 8,
        TlKind.String => 4,
        TlKind.Bytes => 4,
        TlKind.Named => model.RequireRoot(element.Name).MinSize,
        _ => throw new SchemaException($"Unsupported vector element {element}."),
    };

    private static void EmitMethod(StringBuilder sb, ApiModel model, ApiMethodInfo method)
    {
        var function = method.Function;
        string result = ResultType(model, method.ResultType);
        ApiModel.ValidateProperties(method.ClassName, function, method: true);
        CodeText.Line(sb, $"/// <summary>{function.Name}#{function.Id.ToString("x8", CultureInfo.InvariantCulture)}.</summary>");
        CodeText.Line(sb, $"public sealed class {method.ClassName} : IStaticApiMethod<{result}>");
        CodeText.Line(sb, "{");
        CodeText.Line(sb, $"    public string Name => \"{function.Name}\";");
        CodeText.Line(sb, $"    public uint ConstructorId => 0x{function.Id:X8}u;");
        CodeText.Blank(sb);
        EmitProperties(sb, model, function, method.ClassName, method: true);
        CodeText.Blank(sb);
        CodeText.Line(sb, "    public int Size()");
        CodeText.Line(sb, "    {");
        EmitSizeBody(sb, model, function, method.ClassName, 2, method: true);
        CodeText.Line(sb, "    }");
        CodeText.Blank(sb);
        CodeText.Line(sb, "    public void Write(ref TlWriter writer)");
        CodeText.Line(sb, "    {");
        EmitWriteBody(sb, model, function, method.ClassName, 2, writeConstructorId: true, method: true);
        CodeText.Line(sb, "    }");
        CodeText.Blank(sb);
        CodeText.Line(sb, $"    public {result} Decode(ReadOnlySpan<byte> body) => ReadResult(body);");
        CodeText.Blank(sb);
        CodeText.Line(sb, $"    public static {result} ReadResult(ReadOnlySpan<byte> body)");
        CodeText.Line(sb, "    {");
        EmitResultRead(sb, model, method.ResultType, 2);
        CodeText.Line(sb, "    }");
        CodeText.Line(sb, "}");
    }

    private static string ResultType(ApiModel model, TlType type) => type.Kind switch
    {
        TlKind.Int => "int",
        TlKind.Long => "long",
        TlKind.Double => "double",
        TlKind.String => "string",
        TlKind.Bytes => "byte[]",
        TlKind.Bool => "bool",
        TlKind.Vector => ApiModel.ElementType(model, type.Element!) + "[]",
        TlKind.Named => model.RequireRoot(type.Name).ClassName,
        _ => throw new SchemaException($"Unsupported result type {type}."),
    };

    private static void EmitResultRead(StringBuilder sb, ApiModel model, TlType type, int indent)
    {
        string ind = CodeText.Indent(indent);
        switch (type.Kind)
        {
            case TlKind.Named:
                CodeText.Line(sb, $"{ind}return {Global(model.RequireRoot(type.Name).ClassName)}.Read(body);");
                return;
            case TlKind.Vector:
                CodeText.Line(sb, $"{ind}var reader = new TlReader(body);");
                CodeText.Line(sb, $"{ind}{ResultType(model, type)} value = ApiVectors.ReadV{ApiModel.VectorKey(type.Element!)}(ref reader, 1);");
                break;
            case TlKind.Int:
                CodeText.Line(sb, $"{ind}var reader = new TlReader(body);");
                CodeText.Line(sb, $"{ind}int value = reader.ReadInt32();");
                break;
            case TlKind.Long:
                CodeText.Line(sb, $"{ind}var reader = new TlReader(body);");
                CodeText.Line(sb, $"{ind}long value = reader.ReadInt64();");
                break;
            case TlKind.Double:
                CodeText.Line(sb, $"{ind}var reader = new TlReader(body);");
                CodeText.Line(sb, $"{ind}double value = BitConverter.Int64BitsToDouble(reader.ReadInt64());");
                break;
            case TlKind.String:
                CodeText.Line(sb, $"{ind}var reader = new TlReader(body);");
                CodeText.Line(sb, $"{ind}string value = reader.ReadString();");
                break;
            case TlKind.Bytes:
                CodeText.Line(sb, $"{ind}var reader = new TlReader(body);");
                CodeText.Line(sb, $"{ind}byte[] value = reader.ReadBytes();");
                break;
            case TlKind.Bool:
                CodeText.Line(sb, $"{ind}var reader = new TlReader(body);");
                CodeText.Line(sb, $"{ind}bool value = ApiWire.ReadBoolValue(ref reader);");
                break;
            default:
                throw new SchemaException($"Unsupported result type {type}.");
        }
        CodeText.Line(sb, $"{ind}reader.RequireEnd();");
        CodeText.Line(sb, $"{ind}return value;");
    }

    private static void EmitRoot(StringBuilder sb, ApiModel model, ApiRoot root)
    {
        if (!root.IsPolymorphic)
        {
            EmitSingleRoot(sb, model, root);
            return;
        }

        CodeText.Line(sb, $"/// <summary>Closed family of {root.Name} constructors.</summary>");
        CodeText.Line(sb, $"public closed class {root.ClassName}");
        CodeText.Line(sb, "{");
        CodeText.Line(sb, "    public abstract int EncodedSize();");
        CodeText.Blank(sb);
        CodeText.Line(sb, "    public abstract void Encode(ref TlWriter writer);");
        CodeText.Blank(sb);
        EmitPublicRead(sb, root.ClassName);
        CodeText.Blank(sb);
        CodeText.Line(sb, $"    internal static {root.ClassName} ReadValue(ref TlReader reader, int depth)");
        CodeText.Line(sb, "    {");
        CodeText.Line(sb, "        if (depth > ApiWire.MaxDepth)");
        CodeText.Line(sb, "            throw new InvalidDataException(\"TL nesting exceeds the supported depth.\");");
        CodeText.Line(sb, "        uint id = reader.ReadUInt32();");
        CodeText.Line(sb, "        switch (id)");
        CodeText.Line(sb, "        {");
        foreach (var constructor in root.Constructors)
        {
            string derived = CodeText.TypeName(constructor.Name);
            CodeText.Line(sb, $"            case 0x{constructor.Id:X8}u: return {derived}.ReadBody(ref reader, depth);");
        }
        CodeText.Line(sb, "            default:");
        CodeText.Line(sb, $"                throw new InvalidDataException(\"Unknown {root.Name} constructor 0x\" + id.ToString(\"X8\") + \".\");");
        CodeText.Line(sb, "        }");
        CodeText.Line(sb, "    }");
        CodeText.Line(sb, "}");
        foreach (var constructor in root.Constructors)
        {
            CodeText.Blank(sb);
            EmitDerivedRoot(sb, model, root, constructor);
        }
    }

    private static void EmitSingleRoot(StringBuilder sb, ApiModel model, ApiRoot root)
    {
        var constructor = root.Constructors[0];
        ApiModel.ValidateProperties(root.ClassName, constructor, method: false);
        CodeText.Line(sb, $"/// <summary>{constructor.Name}#{constructor.Id.ToString("x8", CultureInfo.InvariantCulture)}.</summary>");
        CodeText.Line(sb, $"public sealed class {root.ClassName}");
        CodeText.Line(sb, "{");
        EmitProperties(sb, model, constructor, root.ClassName, method: false);
        CodeText.Blank(sb);
        CodeText.Line(sb, "    public int EncodedSize()");
        CodeText.Line(sb, "    {");
        EmitSizeBody(sb, model, constructor, root.ClassName, 2, method: false);
        CodeText.Line(sb, "    }");
        CodeText.Blank(sb);
        CodeText.Line(sb, "    public void Encode(ref TlWriter writer)");
        CodeText.Line(sb, "    {");
        EmitWriteBody(sb, model, constructor, root.ClassName, 2, writeConstructorId: true, method: false);
        CodeText.Line(sb, "    }");
        CodeText.Blank(sb);
        EmitPublicRead(sb, root.ClassName);
        CodeText.Blank(sb);
        CodeText.Line(sb, $"    internal static {root.ClassName} ReadValue(ref TlReader reader, int depth)");
        CodeText.Line(sb, "    {");
        CodeText.Line(sb, "        if (depth > ApiWire.MaxDepth)");
        CodeText.Line(sb, "            throw new InvalidDataException(\"TL nesting exceeds the supported depth.\");");
        CodeText.Line(sb, $"        if (reader.ReadUInt32() != 0x{constructor.Id:X8}u)");
        CodeText.Line(sb, $"            throw new InvalidDataException(\"TL body does not contain a {constructor.Name} constructor.\");");
        EmitReadLocals(sb, model, constructor, root.ClassName, 2);
        EmitInitializer(sb, constructor, root.ClassName, 2);
        CodeText.Line(sb, "    }");
        CodeText.Line(sb, "}");
    }

    private static void EmitDerivedRoot(StringBuilder sb, ApiModel model, ApiRoot root, TlConstructor constructor)
    {
        string derived = CodeText.TypeName(constructor.Name);
        ApiModel.ValidateProperties(derived, constructor, method: false);
        CodeText.Line(sb, $"/// <summary>{constructor.Name}#{constructor.Id.ToString("x8", CultureInfo.InvariantCulture)}.</summary>");
        CodeText.Line(sb, $"public sealed class {derived} : {root.ClassName}");
        CodeText.Line(sb, "{");
        EmitProperties(sb, model, constructor, derived, method: false);
        CodeText.Blank(sb);
        CodeText.Line(sb, "    public override int EncodedSize()");
        CodeText.Line(sb, "    {");
        EmitSizeBody(sb, model, constructor, derived, 2, method: false);
        CodeText.Line(sb, "    }");
        CodeText.Blank(sb);
        CodeText.Line(sb, "    public override void Encode(ref TlWriter writer)");
        CodeText.Line(sb, "    {");
        EmitWriteBody(sb, model, constructor, derived, 2, writeConstructorId: true, method: false);
        CodeText.Line(sb, "    }");
        CodeText.Blank(sb);
        CodeText.Line(sb, $"    internal static {derived} ReadBody(ref TlReader reader, int depth)");
        CodeText.Line(sb, "    {");
        EmitReadLocals(sb, model, constructor, derived, 2);
        EmitInitializer(sb, constructor, derived, 2);
        CodeText.Line(sb, "    }");
        CodeText.Line(sb, "}");
    }

    private static void EmitPublicRead(StringBuilder sb, string className)
    {
        CodeText.Line(sb, $"    public static {className} Read(ReadOnlySpan<byte> body)");
        CodeText.Line(sb, "    {");
        CodeText.Line(sb, "        var reader = new TlReader(body);");
        CodeText.Line(sb, $"        {className} value = ReadValue(ref reader, 1);");
        CodeText.Line(sb, "        reader.RequireEnd();");
        CodeText.Line(sb, "        return value;");
        CodeText.Line(sb, "    }");
    }

    private static void EmitProperties(StringBuilder sb, ApiModel model, TlConstructor constructor, string className,
        bool method)
    {
        foreach (var field in constructor.Fields)
        {
            if (field.Type.Kind == TlKind.Flags)
                continue;
            string property = ApiModel.PropertyName(className, constructor, field, method);
            string type = ApiModel.PropertyType(model, field.Type, field.FlagBit is not null);
            CodeText.Line(sb, $"    public {type} {property} {{ get; init; }}{PropertyInitializer(field)}");
        }
    }

    private static string PropertyInitializer(TlField field)
    {
        if (field.FlagBit is not null)
            return string.Empty;
        return field.Type.Kind switch
        {
            TlKind.String => " = \"\";",
            TlKind.Bytes => " = [];",
            TlKind.Vector => " = [];",
            TlKind.Named when ApiModel.IsInt256(field.Type) => " = [];",
            TlKind.Named => " = null!;",
            _ => string.Empty,
        };
    }

    private static void EmitReadLocals(StringBuilder sb, ApiModel model, TlConstructor constructor, string className, int indent)
    {
        string ind = CodeText.Indent(indent);
        foreach (var field in constructor.Fields)
        {
            if (field.Type.Kind == TlKind.Flags)
            {
                CodeText.Line(sb, $"{ind}int {FlagsVariable(field)} = reader.ReadInt32();");
                continue;
            }
            string property = ApiModel.PropertyName(className, constructor, field, method: false);
            string local = "field" + property;
            string type = ApiModel.PropertyType(model, field.Type, field.FlagBit is not null);
            if (field.Type.Kind == TlKind.True)
            {
                int bit = field.FlagBit
                    ?? throw new SchemaException($"{constructor.Name}.{field.Name}: unconditional true has no wire form.");
                CodeText.Line(sb, $"{ind}bool {local} = ({FlagsVariable(field)} & (1u << {bit})) != 0;");
            }
            else if (field.FlagBit is int flagBit)
            {
                CodeText.Line(sb, $"{ind}{type} {local} = ({FlagsVariable(field)} & (1u << {flagBit})) != 0"
                    + $" ? {ReadExpression(model, field.Type)} : null;");
            }
            else
            {
                CodeText.Line(sb, $"{ind}{type} {local} = {ReadExpression(model, field.Type)};");
            }
        }
    }

    private static void EmitInitializer(StringBuilder sb, TlConstructor constructor, string className, int indent)
    {
        string ind = CodeText.Indent(indent);
        CodeText.Line(sb, $"{ind}return new {className}");
        CodeText.Line(sb, $"{ind}{{");
        foreach (var field in constructor.Fields)
        {
            if (field.Type.Kind == TlKind.Flags)
                continue;
            string property = ApiModel.PropertyName(className, constructor, field, method: false);
            CodeText.Line(sb, $"{ind}    {property} = field{property},");
        }
        CodeText.Line(sb, $"{ind}}};");
    }

    private static string FlagsVariable(TlField field) => field.FlagWord == 0 ? "flags" : "flags2";

    private static string Global(string typeName) => "global::GrapeTD.Api.Schema." + typeName;

    private static string ReadExpression(ApiModel model, TlType type) => type.Kind switch
    {
        TlKind.Int => "reader.ReadInt32()",
        TlKind.Long => "reader.ReadInt64()",
        TlKind.Double => "BitConverter.Int64BitsToDouble(reader.ReadInt64())",
        TlKind.String => "reader.ReadString()",
        TlKind.Bytes => "reader.ReadBytes()",
        TlKind.Bool => "ApiWire.ReadBoolValue(ref reader)",
        TlKind.Vector => $"ApiVectors.ReadV{ApiModel.VectorKey(type.Element!)}(ref reader, depth + 1)",
        TlKind.Named when ApiModel.IsInt256(type) => "reader.ReadRaw(32).ToArray()",
        TlKind.Named => $"{Global(model.RequireRoot(type.Name).ClassName)}.ReadValue(ref reader, depth + 1)",
        _ => throw new SchemaException($"Cannot read TL type {type}."),
    };

    private static void EmitSizeBody(StringBuilder sb, ApiModel model, TlConstructor constructor, string className, int indent, bool method)
    {
        string ind = CodeText.Indent(indent);
        CodeText.Line(sb, $"{ind}int size = 4;");
        foreach (var field in constructor.Fields)
        {
            if (field.Type.Kind == TlKind.Flags)
            {
                CodeText.Line(sb, $"{ind}size = checked(size + 4);");
                continue;
            }
            if (field.Type.Kind == TlKind.True)
                continue;
            string property = ApiModel.PropertyName(className, constructor, field, method: method);
            if (field.FlagBit is null)
            {
                EmitSizeAdd(sb, model, field.Type, property, ind);
                continue;
            }
            string presence = ApiModel.IsNullableValueType(field.Type)
                ? $"{property}.HasValue"
                : $"{property} is not null";
            CodeText.Line(sb, $"{ind}if ({presence})");
            CodeText.Line(sb, $"{ind}{{");
            EmitSizeAdd(sb, model, field.Type, property, ind + "    ");
            CodeText.Line(sb, $"{ind}}}");
        }
        CodeText.Line(sb, $"{ind}return size;");
    }

    private static void EmitSizeAdd(StringBuilder sb, ApiModel model, TlType type, string property, string ind)
    {
        if (ApiModel.IsInt256(type))
        {
            CodeText.Line(sb, $"{ind}if ({property}.Length != 32)");
            CodeText.Line(sb, $"{ind}    throw new InvalidOperationException(\"int256 must be exactly 32 bytes.\");");
            CodeText.Line(sb, $"{ind}size = checked(size + 32);");
            return;
        }
        string expression = type.Kind switch
        {
            TlKind.Int => "4",
            TlKind.Long => "8",
            TlKind.Double => "8",
            TlKind.Bool => "4",
            TlKind.String => $"TlWriter.SizeOfString({property})",
            TlKind.Bytes => $"TlWriter.SizeOfBytes({property}.Length)",
            TlKind.Vector => $"ApiVectors.SizeV{ApiModel.VectorKey(type.Element!)}({property})",
            TlKind.Named => $"{property}.EncodedSize()",
            _ => throw new SchemaException($"Cannot size TL type {type}."),
        };
        CodeText.Line(sb, $"{ind}size = checked(size + {expression});");
    }

    private static void EmitWriteBody(StringBuilder sb, ApiModel model, TlConstructor constructor, string className, int indent,
        bool writeConstructorId, bool method)
    {
        string ind = CodeText.Indent(indent);
        foreach (var field in constructor.Fields)
        {
            if (field.Type.Kind == TlKind.Flags)
                CodeText.Line(sb, $"{ind}int {FlagsVariable(field)} = 0;");
        }
        foreach (var field in constructor.Fields)
        {
            if (field.FlagBit is not int bit || field.Type.Kind == TlKind.True)
                continue;
            string property = ApiModel.PropertyName(className, constructor, field, method: method);
            string presence = ApiModel.IsNullableValueType(field.Type)
                ? $"{property}.HasValue"
                : $"{property} is not null";
            CodeText.Line(sb, $"{ind}if ({presence}) {FlagsVariable(field)} |= 1 << {bit};");
        }
        foreach (var field in constructor.Fields)
        {
            if (field.Type.Kind == TlKind.True && field.FlagBit is int trueBit)
            {
                string property = ApiModel.PropertyName(className, constructor, field, method: method);
                CodeText.Line(sb, $"{ind}if ({property}) {FlagsVariable(field)} |= 1 << {trueBit};");
            }
        }
        if (writeConstructorId)
            CodeText.Line(sb, $"{ind}writer.WriteUInt32(0x{constructor.Id:X8}u);");
        foreach (var field in constructor.Fields)
        {
            if (field.Type.Kind == TlKind.Flags)
            {
                CodeText.Line(sb, $"{ind}writer.WriteInt32({FlagsVariable(field)});");
                continue;
            }
            if (field.Type.Kind == TlKind.True)
                continue;
            string property = ApiModel.PropertyName(className, constructor, field, method: method);
            if (field.FlagBit is null)
            {
                EmitWriteStatement(sb, field.Type, property, ind);
                continue;
            }
            string presence = ApiModel.IsNullableValueType(field.Type)
                ? $"{property}.HasValue"
                : $"{property} is not null";
            CodeText.Line(sb, $"{ind}if ({presence})");
            CodeText.Line(sb, $"{ind}{{");
            EmitWriteStatement(sb, field.Type, ApiModel.IsNullableValueType(field.Type) ? property + ".Value" : property,
                ind + "    ");
            CodeText.Line(sb, $"{ind}}}");
        }
    }

    private static void EmitWriteStatement(StringBuilder sb, TlType type, string accessor, string ind)
    {
        if (ApiModel.IsInt256(type))
        {
            CodeText.Line(sb, $"{ind}if ({accessor}.Length != 32)");
            CodeText.Line(sb, $"{ind}    throw new InvalidOperationException(\"int256 must be exactly 32 bytes.\");");
            CodeText.Line(sb, $"{ind}writer.WriteRaw({accessor});");
            return;
        }
        string statement = type.Kind switch
        {
            TlKind.Int => $"writer.WriteInt32({accessor});",
            TlKind.Long => $"writer.WriteInt64({accessor});",
            TlKind.Double => $"writer.WriteInt64(BitConverter.DoubleToInt64Bits({accessor}));",
            TlKind.String => $"writer.WriteString({accessor});",
            TlKind.Bytes => $"writer.WriteBytes({accessor});",
            TlKind.Bool => $"ApiWire.WriteBool(ref writer, {accessor});",
            TlKind.Vector => $"ApiVectors.WriteV{ApiModel.VectorKey(type.Element!)}(ref writer, {accessor});",
            TlKind.Named => $"{accessor}.Encode(ref writer);",
            _ => throw new SchemaException($"Cannot write TL type {type}."),
        };
        CodeText.Line(sb, $"{ind}{statement}");
    }
}
