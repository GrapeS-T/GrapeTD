using System.Globalization;
using System.Text;

namespace GrapeTD.SchemaGen;

internal static class ApiEmitter
{
    private const uint KnownBoolTrueId = 0x997275B5;
    private const uint KnownBoolFalseId = 0xBC799737;
    private const uint KnownVectorId = 0x1CB5C415;

    public static uint RequireVectorId(TlSchema api)
    {
        var vector = api.Require("vector");
        if (vector.Id != KnownVectorId)
            throw new SchemaException($"api vector constructor is {Manifest.FormatId(vector.Id)}, expected 0x1CB5C415.");
        return vector.Id;
    }

    public static string Emit(Manifest manifest, TlSchema api)
    {
        var config = api.Require("config");
        var dcOption = api.Require("dcOption");
        var initConnection = api.Require("initConnection");
        var invokeWithLayer = api.Require("invokeWithLayer");
        var getConfig = api.Require("help.getConfig");
        var boolTrue = api.Require("boolTrue");
        var boolFalse = api.Require("boolFalse");
        var reactions = api.WithResult("Reaction");

        RequireResult(config, "Config");
        RequireResult(dcOption, "DcOption");
        RequireResult(getConfig, "Config");
        RequireResult(initConnection, "X");
        RequireResult(invokeWithLayer, "X");
        RequireResult(boolTrue, "Bool");
        RequireResult(boolFalse, "Bool");
        if (boolTrue.Id != KnownBoolTrueId || boolFalse.Id != KnownBoolFalseId)
            throw new SchemaException("api Bool constructors differ from the TL boolTrue/boolFalse constants.");
        if (reactions.Count == 0)
            throw new SchemaException("api has no constructors with result Reaction.");

        RequireFlagsField(config);
        RequireFlagsField(dcOption);
        if (config.Fields.Count < 40)
            throw new SchemaException($"config has only {config.Fields.Count} fields; expected the full configuration.");
        RequireVectorField(config, "dc_options", "DcOption");
        RequireField(config, "test_mode", TlKind.Bool);
        RequireField(config, "reactions_default", TlKind.Named, flagBit: 15, namedType: "Reaction");
        RequireField(config, "autologin_token", TlKind.String, flagBit: 16);

        RequireField(dcOption, "ipv6", TlKind.True, flagBit: 0);
        RequireField(dcOption, "media_only", TlKind.True, flagBit: 1);
        RequireField(dcOption, "tcpo_only", TlKind.True, flagBit: 2);
        RequireField(dcOption, "cdn", TlKind.True, flagBit: 3);
        RequireField(dcOption, "static", TlKind.True, flagBit: 4);
        RequireField(dcOption, "this_port_only", TlKind.True, flagBit: 5);
        RequireField(dcOption, "id", TlKind.Int);
        RequireField(dcOption, "ip_address", TlKind.String);
        RequireField(dcOption, "port", TlKind.Int);
        RequireField(dcOption, "secret", TlKind.Bytes, flagBit: 10);

        if (getConfig.Fields.Count != 0)
            throw new SchemaException("help.getConfig must not take arguments.");
        RequireField(initConnection, "flags", TlKind.Flags);
        RequireField(initConnection, "api_id", TlKind.Int);
        RequireField(initConnection, "device_model", TlKind.String);
        RequireField(initConnection, "system_version", TlKind.String);
        RequireField(initConnection, "app_version", TlKind.String);
        RequireField(initConnection, "system_lang_code", TlKind.String);
        RequireField(initConnection, "lang_pack", TlKind.String);
        RequireField(initConnection, "lang_code", TlKind.String);
        RequireField(initConnection, "proxy", TlKind.Named, flagBit: 0, namedType: "InputClientProxy");
        RequireField(initConnection, "params", TlKind.Named, flagBit: 1, namedType: "JSONValue");
        RequireField(initConnection, "query", TlKind.Generic, namedType: "X");
        RequireField(invokeWithLayer, "layer", TlKind.Int);
        RequireField(invokeWithLayer, "query", TlKind.Generic, namedType: "X");

        var allowedConfigNames = new HashSet<string>(StringComparer.Ordinal) { "DcOption", "Reaction" };
        ValidateFields(config, allowedConfigNames, api);
        ValidateFields(dcOption, [], api);
        var reactionClassNames = new HashSet<string>(StringComparer.Ordinal);
        foreach (var reaction in reactions)
        {
            ValidateFields(reaction, [], api);
            string className = CodeText.Pascal(reaction.Name);
            if (!reactionClassNames.Add(className))
                throw new SchemaException($"Reaction constructor '{reaction.Name}' collides on class name '{className}'.");
        }

        int dcOptionMinSize = MinSize(TlType.Named("DcOption"), api);

        var sb = new StringBuilder();
        CodeText.Header(sb, manifest);
        CodeText.Line(sb, "using GrapeTD.Tl;");
        CodeText.Blank(sb);
        CodeText.Line(sb, "namespace GrapeTD.Api.Schema;");
        CodeText.Blank(sb);
        CodeText.Line(sb, "/// <summary>Typed API codec for the bootstrap slice.</summary>");
        CodeText.Line(sb, "public static class ApiCodec");
        CodeText.Line(sb, "{");
        CodeText.Line(sb, $"    /// <summary>API layer pinned by schemas/manifest.json.</summary>");
        CodeText.Line(sb, $"    public const int Layer = {manifest.Layer.ToString(CultureInfo.InvariantCulture)};");
        CodeText.Blank(sb);
        EmitConstants(sb, config, dcOption, initConnection, invokeWithLayer, getConfig, boolTrue, boolFalse, reactions);
        EmitWriteGetConfig(sb);
        EmitReadConfig(sb, config);
        EmitDcOptionVectorReader(sb, dcOptionMinSize);
        EmitDcOptionReader(sb, dcOption);
        EmitReactionReader(sb, reactions);
        EmitBoolReader(sb);
        CodeText.Line(sb, "}");
        CodeText.Blank(sb);
        EmitConfigClass(sb, config);
        CodeText.Blank(sb);
        EmitDcOptionClass(sb, dcOption);
        CodeText.Blank(sb);
        EmitReactionClasses(sb, reactions);
        return sb.ToString();
    }

    private static void EmitConstants(StringBuilder sb, TlConstructor config, TlConstructor dcOption,
        TlConstructor initConnection, TlConstructor invokeWithLayer, TlConstructor getConfig,
        TlConstructor boolTrue, TlConstructor boolFalse, IReadOnlyList<TlConstructor> reactions)
    {
        CodeText.Line(sb, $"    private const uint ConfigId = {Manifest.FormatId(config.Id)};");
        CodeText.Line(sb, $"    private const uint DcOptionId = {Manifest.FormatId(dcOption.Id)};");
        CodeText.Line(sb, $"    private const uint VectorId = {Manifest.FormatId(KnownVectorId)};");
        CodeText.Line(sb, $"    private const uint GetConfigId = {Manifest.FormatId(getConfig.Id)};");
        CodeText.Line(sb, $"    private const uint InitConnectionId = {Manifest.FormatId(initConnection.Id)};");
        CodeText.Line(sb, $"    private const uint InvokeWithLayerId = {Manifest.FormatId(invokeWithLayer.Id)};");
        CodeText.Line(sb, $"    private const uint BoolTrueId = {Manifest.FormatId(boolTrue.Id)};");
        CodeText.Line(sb, $"    private const uint BoolFalseId = {Manifest.FormatId(boolFalse.Id)};");
        foreach (var reaction in reactions)
            CodeText.Line(sb, $"    private const uint {CodeText.Pascal(reaction.Name)}Id = {Manifest.FormatId(reaction.Id)};");
        CodeText.Blank(sb);
    }

    private static void EmitWriteGetConfig(StringBuilder sb)
    {
        CodeText.Line(sb, "    /// <summary>Writes invokeWithLayer(initConnection(help.getConfig)) without proxy or params.</summary>");
        CodeText.Line(sb, "    public static byte[] WriteGetConfig(int apiId, string deviceModel, string systemVersion, string appVersion,");
        CodeText.Line(sb, "        string systemLangCode, string langPack, string langCode)");
        CodeText.Line(sb, "    {");
        CodeText.Line(sb, "        int size = checked(24");
        CodeText.Line(sb, "            + TlWriter.SizeOfString(deviceModel)");
        CodeText.Line(sb, "            + TlWriter.SizeOfString(systemVersion)");
        CodeText.Line(sb, "            + TlWriter.SizeOfString(appVersion)");
        CodeText.Line(sb, "            + TlWriter.SizeOfString(systemLangCode)");
        CodeText.Line(sb, "            + TlWriter.SizeOfString(langPack)");
        CodeText.Line(sb, "            + TlWriter.SizeOfString(langCode));");
        CodeText.Line(sb, "        var buffer = new byte[size];");
        CodeText.Line(sb, "        var writer = new TlWriter(buffer);");
        CodeText.Line(sb, "        writer.WriteUInt32(InvokeWithLayerId);");
        CodeText.Line(sb, "        writer.WriteInt32(Layer);");
        CodeText.Line(sb, "        writer.WriteUInt32(InitConnectionId);");
        CodeText.Line(sb, "        writer.WriteInt32(0);");
        CodeText.Line(sb, "        writer.WriteInt32(apiId);");
        CodeText.Line(sb, "        writer.WriteString(deviceModel);");
        CodeText.Line(sb, "        writer.WriteString(systemVersion);");
        CodeText.Line(sb, "        writer.WriteString(appVersion);");
        CodeText.Line(sb, "        writer.WriteString(systemLangCode);");
        CodeText.Line(sb, "        writer.WriteString(langPack);");
        CodeText.Line(sb, "        writer.WriteString(langCode);");
        CodeText.Line(sb, "        writer.WriteUInt32(GetConfigId);");
        CodeText.Line(sb, "        if (writer.Written != buffer.Length)");
        CodeText.Line(sb, "            throw new InvalidOperationException(\"TL writer size mismatch for help.getConfig.\");");
        CodeText.Line(sb, "        return buffer;");
        CodeText.Line(sb, "    }");
        CodeText.Blank(sb);
    }

    private static void EmitReadConfig(StringBuilder sb, TlConstructor config)
    {
        CodeText.Line(sb, "    /// <summary>Reads the boxed config result of help.getConfig and requires the whole body.</summary>");
        CodeText.Line(sb, "    public static Config ReadConfig(ReadOnlySpan<byte> body)");
        CodeText.Line(sb, "    {");
        CodeText.Line(sb, "        var reader = new TlReader(body);");
        CodeText.Line(sb, "        if (reader.ReadUInt32() != ConfigId)");
        CodeText.Line(sb, "            throw new InvalidDataException(\"TL body does not contain a config constructor.\");");
        CodeText.Line(sb, "        int flags = reader.ReadInt32();");
        EmitLocals(sb, config, indent: 2);
        CodeText.Line(sb, "        reader.RequireEnd();");
        EmitInitializer(sb, config, "Config", indent: 2);
        CodeText.Line(sb, "    }");
        CodeText.Blank(sb);
    }

    private static void EmitDcOptionVectorReader(StringBuilder sb, int minSize)
    {
        CodeText.Line(sb, "    private static DcOption[] ReadDcOptionVector(ref TlReader reader)");
        CodeText.Line(sb, "    {");
        CodeText.Line(sb, "        if (reader.ReadUInt32() != VectorId)");
        CodeText.Line(sb, "            throw new InvalidDataException(\"TL body does not contain a vector of dcOption.\");");
        CodeText.Line(sb, $"        int count = reader.ReadCount({minSize.ToString(CultureInfo.InvariantCulture)});");
        CodeText.Line(sb, "        var items = new DcOption[count];");
        CodeText.Line(sb, "        for (int index = 0; index < count; ++index)");
        CodeText.Line(sb, "            items[index] = ReadDcOption(ref reader);");
        CodeText.Line(sb, "        return items;");
        CodeText.Line(sb, "    }");
        CodeText.Blank(sb);
    }

    private static void EmitDcOptionReader(StringBuilder sb, TlConstructor dcOption)
    {
        CodeText.Line(sb, "    private static DcOption ReadDcOption(ref TlReader reader)");
        CodeText.Line(sb, "    {");
        CodeText.Line(sb, "        if (reader.ReadUInt32() != DcOptionId)");
        CodeText.Line(sb, "            throw new InvalidDataException(\"TL body does not contain a dcOption constructor.\");");
        CodeText.Line(sb, "        int flags = reader.ReadInt32();");
        EmitLocals(sb, dcOption, indent: 2);
        EmitInitializer(sb, dcOption, "DcOption", indent: 2);
        CodeText.Line(sb, "    }");
        CodeText.Blank(sb);
    }

    private static void EmitReactionReader(StringBuilder sb, IReadOnlyList<TlConstructor> reactions)
    {
        CodeText.Line(sb, "    private static Reaction ReadReaction(ref TlReader reader)");
        CodeText.Line(sb, "    {");
        CodeText.Line(sb, "        uint id = reader.ReadUInt32();");
        CodeText.Line(sb, "        switch (id)");
        CodeText.Line(sb, "        {");
        foreach (var reaction in reactions)
        {
            string className = CodeText.Pascal(reaction.Name);
            CodeText.Line(sb, $"            case {className}Id:");
            CodeText.Line(sb, "            {");
            bool hasFlags = reaction.Fields.Count > 0 && reaction.Fields[0].Type.Kind == TlKind.Flags;
            if (hasFlags)
            {
                CodeText.Line(sb, "                int flags = reader.ReadInt32();");
                EmitLocals(sb, reaction, indent: 4);
            }
            else
            {
                EmitLocals(sb, reaction, indent: 4);
            }
            EmitInitializer(sb, reaction, className, indent: 4);
            CodeText.Line(sb, "            }");
        }
        CodeText.Line(sb, "            default:");
        CodeText.Line(sb, "                throw new InvalidDataException(\"Unknown Reaction constructor 0x\" + id.ToString(\"X8\") + \".\");");
        CodeText.Line(sb, "        }");
        CodeText.Line(sb, "    }");
        CodeText.Blank(sb);
    }

    private static void EmitBoolReader(StringBuilder sb)
    {
        CodeText.Line(sb, "    private static bool ReadBool(ref TlReader reader)");
        CodeText.Line(sb, "    {");
        CodeText.Line(sb, "        uint id = reader.ReadUInt32();");
        CodeText.Line(sb, "        return id switch");
        CodeText.Line(sb, "        {");
        CodeText.Line(sb, "            BoolTrueId => true,");
        CodeText.Line(sb, "            BoolFalseId => false,");
        CodeText.Line(sb, "            _ => throw new InvalidDataException(\"Unknown Bool constructor 0x\" + id.ToString(\"X8\") + \".\"),");
        CodeText.Line(sb, "        };");
        CodeText.Line(sb, "    }");
    }

    private static void EmitLocals(StringBuilder sb, TlConstructor constructor, int indent)
    {
        foreach (var field in constructor.Fields)
        {
            if (field.Type.Kind == TlKind.Flags)
                continue;
            string property = CodeText.Pascal(field.Name);
            string local = "field" + property;
            if (field.Type.Kind == TlKind.True)
            {
                int bit = field.FlagBit
                    ?? throw new SchemaException($"{constructor.Name}.{field.Name}: unconditional true has no wire form.");
                CodeText.Line(sb, $"{CodeText.Indent(indent)}bool {local} = (flags & (1u << {bit})) != 0;");
                continue;
            }
            string type = PropertyType(field.Type, field.FlagBit is not null);
            string expression = ReadExpression(field.Type, $"{constructor.Name}.{field.Name}");
            if (field.FlagBit is int flagBit)
                CodeText.Line(sb, $"{CodeText.Indent(indent)}{type} {local} = (flags & (1u << {flagBit})) != 0 ? {expression} : null;");
            else
                CodeText.Line(sb, $"{CodeText.Indent(indent)}{type} {local} = {expression};");
        }
    }

    private static void EmitInitializer(StringBuilder sb, TlConstructor constructor, string typeName, int indent)
    {
        CodeText.Line(sb, $"{CodeText.Indent(indent)}return new {typeName}");
        CodeText.Line(sb, $"{CodeText.Indent(indent)}{{");
        foreach (var field in constructor.Fields)
        {
            if (field.Type.Kind == TlKind.Flags)
                continue;
            string property = CodeText.Pascal(field.Name);
            CodeText.Line(sb, $"{CodeText.Indent(indent + 1)}{property} = field{property},");
        }
        CodeText.Line(sb, $"{CodeText.Indent(indent)}}};");
    }

    private static void EmitConfigClass(StringBuilder sb, TlConstructor config)
    {
        CodeText.Line(sb, "/// <summary>config#cc1a241e: the full server configuration.</summary>");
        CodeText.Line(sb, "public sealed class Config");
        CodeText.Line(sb, "{");
        EmitProperties(sb, config);
        CodeText.Line(sb, "}");
    }

    private static void EmitDcOptionClass(StringBuilder sb, TlConstructor dcOption)
    {
        CodeText.Line(sb, "/// <summary>dcOption#18b7a10d: one data-center endpoint.</summary>");
        CodeText.Line(sb, "public sealed class DcOption");
        CodeText.Line(sb, "{");
        EmitProperties(sb, dcOption);
        CodeText.Line(sb, "}");
    }

    private static void EmitReactionClasses(StringBuilder sb, IReadOnlyList<TlConstructor> reactions)
    {
        CodeText.Line(sb, "/// <summary>Closed family of reaction constructors returned by the pinned layer.</summary>");
        CodeText.Line(sb, "public closed class Reaction");
        CodeText.Line(sb, "{");
        CodeText.Line(sb, "}");
        foreach (var reaction in reactions)
        {
            string className = CodeText.Pascal(reaction.Name);
            CodeText.Blank(sb);
            CodeText.Line(sb, $"/// <summary>{reaction.Name}#{reaction.Id.ToString("x8", CultureInfo.InvariantCulture)}.</summary>");
            CodeText.Line(sb, $"public sealed class {className} : Reaction");
            CodeText.Line(sb, "{");
            EmitProperties(sb, reaction);
            CodeText.Line(sb, "}");
        }
    }

    private static void EmitProperties(StringBuilder sb, TlConstructor constructor)
    {
        foreach (var field in constructor.Fields)
        {
            if (field.Type.Kind == TlKind.Flags)
                continue;
            string property = CodeText.Pascal(field.Name);
            string type = PropertyType(field.Type, field.FlagBit is not null);
            string initializer = PropertyInitializer(field.Type, field.FlagBit is not null, $"{constructor.Name}.{field.Name}");
            CodeText.Line(sb, $"    public {type} {property} {{ get; init; }}{initializer}");
        }
    }

    private static string PropertyType(TlType type, bool optional) => type.Kind switch
    {
        TlKind.Int => optional ? "int?" : "int",
        TlKind.Long => optional ? "long?" : "long",
        TlKind.Double => optional ? "double?" : "double",
        TlKind.String => optional ? "string?" : "string",
        TlKind.Bytes => optional ? "byte[]?" : "byte[]",
        TlKind.Bool => optional ? "bool?" : "bool",
        TlKind.True => "bool",
        TlKind.Vector => PropertyType(type.Element!, false) + "[]" + (optional ? "?" : ""),
        TlKind.Named => type.Name + (optional ? "?" : ""),
        _ => throw new SchemaException($"Cannot expose TL type {type} as a property."),
    };

    private static string PropertyInitializer(TlType type, bool optional, string context)
    {
        if (optional)
            return string.Empty;
        return type.Kind switch
        {
            TlKind.String => " = \"\";",
            TlKind.Bytes or TlKind.Vector => " = [];",
            TlKind.Named => throw new SchemaException($"{context}: a required named type needs an explicit default."),
            _ => string.Empty,
        };
    }

    private static string ReadExpression(TlType type, string context) => type.Kind switch
    {
        TlKind.Int => "reader.ReadInt32()",
        TlKind.Long => "reader.ReadInt64()",
        TlKind.String => "reader.ReadString()",
        TlKind.Bytes => "reader.ReadBytes()",
        TlKind.Bool => "ReadBool(ref reader)",
        TlKind.Vector => type.Element is { Kind: TlKind.Named, Name: "DcOption" }
            ? "ReadDcOptionVector(ref reader)"
            : throw new SchemaException($"{context}: only Vector<DcOption> is supported."),
        TlKind.Named when type.Name == "DcOption" => "ReadDcOption(ref reader)",
        TlKind.Named when type.Name == "Reaction" => "ReadReaction(ref reader)",
        _ => throw new SchemaException($"{context}: cannot read TL type {type}."),
    };

    private static void RequireFlagsField(TlConstructor constructor)
    {
        if (constructor.Fields.Count == 0 || constructor.Fields[0].Name != "flags"
            || constructor.Fields[0].Type.Kind != TlKind.Flags || constructor.Fields[0].FlagWord != 0)
            throw new SchemaException($"{constructor.Name}: first field must be flags:#.");
        for (int index = 1; index < constructor.Fields.Count; ++index)
            if (constructor.Fields[index].Type.Kind == TlKind.Flags)
                throw new SchemaException($"{constructor.Name}: duplicate flags field.");
    }

    private static void ValidateFields(TlConstructor constructor, HashSet<string> allowedNamed, TlSchema api)
    {
        bool hasFlags = false;
        bool hasConditional = false;
        for (int index = 0; index < constructor.Fields.Count; ++index)
        {
            var field = constructor.Fields[index];
            if (field.Type.Kind == TlKind.Flags)
            {
                if (index != 0 || field.Name != "flags" || field.FlagWord != 0)
                    throw new SchemaException($"{constructor.Name}: only a leading flags:# field is supported.");
                hasFlags = true;
                continue;
            }
            if (field.FlagWord != 0)
                throw new SchemaException($"{constructor.Name}.{field.Name}: flags2 is not supported by the focused generator.");
            if (field.FlagBit is not null)
                hasConditional = true;
            if (field.Type.Kind == TlKind.True)
            {
                if (field.FlagBit is null)
                    throw new SchemaException($"{constructor.Name}.{field.Name}: unconditional true has no wire form.");
                continue;
            }
            EnsureSupported(field.Type, allowedNamed, $"{constructor.Name}.{field.Name}", api);
        }
        if (hasConditional && !hasFlags)
            throw new SchemaException($"{constructor.Name}: conditional fields require a leading flags field.");
    }

    private static void EnsureSupported(TlType type, HashSet<string> allowedNamed, string context, TlSchema api)
    {
        switch (type.Kind)
        {
            case TlKind.Int:
            case TlKind.Long:
            case TlKind.String:
            case TlKind.Bytes:
            case TlKind.Bool:
                return;
            case TlKind.Vector:
                EnsureSupported(type.Element!, allowedNamed, context, api);
                return;
            case TlKind.Named:
                if (!allowedNamed.Contains(type.Name))
                    throw new SchemaException($"{context}: named type '{type.Name}' is outside the focused generated set.");
                if (api.WithResult(type.Name).Count == 0)
                    throw new SchemaException($"{context}: no constructor produces '{type.Name}'.");
                return;
            default:
                throw new SchemaException($"{context}: TL type {type} is not supported by the focused generator.");
        }
    }

    private static int MinSize(TlType type, TlSchema api)
    {
        switch (type.Kind)
        {
            case TlKind.Int:
            case TlKind.Bool:
            case TlKind.Flags:
                return 4;
            case TlKind.Long:
            case TlKind.Double:
                return 8;
            case TlKind.String:
            case TlKind.Bytes:
            case TlKind.Vector:
                return 4;
            case TlKind.True:
                return 0;
            case TlKind.Named:
                var constructors = api.WithResult(type.Name);
                if (constructors.Count == 0)
                    throw new SchemaException($"Cannot size named type '{type.Name}'.");
                int minimum = int.MaxValue;
                foreach (var constructor in constructors)
                    minimum = Math.Min(minimum, 4 + BodyMinSize(constructor, api));
                return minimum;
            default:
                throw new SchemaException($"Cannot size TL type {type}.");
        }
    }

    private static int BodyMinSize(TlConstructor constructor, TlSchema api)
    {
        int size = 0;
        foreach (var field in constructor.Fields)
        {
            if (field.Type.Kind == TlKind.Flags)
                size += 4;
            else if (field.FlagBit is null)
                size += MinSize(field.Type, api);
        }
        return size;
    }

    private static void RequireResult(TlConstructor constructor, string expected)
    {
        if (!string.Equals(constructor.Result, expected, StringComparison.Ordinal))
            throw new SchemaException(
                $"{constructor.Name}: expected result {expected}, found {constructor.Result}.");
    }

    private static TlField RequireField(TlConstructor constructor, string name, TlKind kind,
        int? flagBit = null, string? namedType = null)
    {
        var field = constructor.Find(name)
            ?? throw new SchemaException($"{constructor.Name}: missing field '{name}'.");
        if (field.Type.Kind != kind || field.FlagBit != flagBit
            || (namedType is not null && !string.Equals(field.Type.Name, namedType, StringComparison.Ordinal)))
            throw new SchemaException(
                $"{constructor.Name}.{name}: expected {kind}{(namedType is null ? "" : " " + namedType)}"
                + $"{(flagBit is null ? "" : " flags." + flagBit)}, found {field.Type} flags.{field.FlagBit}.");
        return field;
    }

    private static void RequireVectorField(TlConstructor constructor, string name, string elementName)
    {
        var field = constructor.Find(name)
            ?? throw new SchemaException($"{constructor.Name}: missing field '{name}'.");
        if (field.FlagBit is not null || field.Type.Kind != TlKind.Vector
            || field.Type.Element is not { Kind: TlKind.Named } element
            || !string.Equals(element.Name, elementName, StringComparison.Ordinal))
            throw new SchemaException($"{constructor.Name}.{name}: expected Vector<{elementName}>.");
    }
}
