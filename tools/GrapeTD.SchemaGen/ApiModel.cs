namespace GrapeTD.SchemaGen;

/// <summary>A TL result type and the concrete classes that produce it.</summary>
internal sealed class ApiRoot(string name, string className, IReadOnlyList<TlConstructor> constructors)
{
    public string Name { get; } = name;
    public string ClassName { get; } = className;
    public IReadOnlyList<TlConstructor> Constructors { get; } = constructors;
    public bool IsPolymorphic => Constructors.Count > 1;
    public int MinSize { get; set; } = 4;
}

/// <summary>An API method with either a concrete result or a decoder supplied by its nested query.</summary>
internal sealed class ApiMethodInfo(TlConstructor function, string className, TlType resultType, TlField? query)
{
    public TlConstructor Function { get; } = function;
    public string ClassName { get; } = className;
    public TlType ResultType { get; } = resultType;
    public TlField? Query { get; } = query;
}

/// <summary>One vector element shape that needs a shared reader/sizer/writer.</summary>
internal sealed class ApiVectorInfo(TlType element, string key)
{
    public TlType Element { get; } = element;
    public string Key { get; } = key;
}

/// <summary>Everything the API emitter needs, resolved from the pinned schema once.</summary>
internal sealed class ApiModel
{
    private const int Infinite = int.MaxValue / 4;

    private static readonly HashSet<string> PrimitiveRoots = new(StringComparer.Ordinal)
    {
        "Bool", "True", "Vector", "Object",
    };

    private static readonly HashSet<string> ReservedClassNames = new(StringComparer.Ordinal)
    {
        "ApiCodec", "ApiWire", "ApiRpc", "ApiConnectionInit", "IApiMethod", "IStaticApiMethod",
        "IApiResultPeers",
    };

    private static readonly HashSet<string> DtoReservedProperties = new(StringComparer.Ordinal)
    {
        "EncodedSize", "Encode", "Read", "ReadValue", "ReadBody",
        "GetType", "ToString", "Equals", "GetHashCode",
    };

    private static readonly HashSet<string> MethodReservedProperties = new(StringComparer.Ordinal)
    {
        "Name", "ConstructorId", "Size", "Write", "Decode", "ReadResult",
        "GetType", "ToString", "Equals", "GetHashCode",
    };

    private ApiModel(IReadOnlyList<ApiRoot> roots, IReadOnlyList<ApiMethodInfo> methods,
        IReadOnlyList<ApiVectorInfo> vectors, IReadOnlyDictionary<string, ApiRoot> byName,
        IReadOnlyDictionary<string, ApiVectorInfo> vectorsByKey)
    {
        Roots = roots;
        Methods = methods;
        Vectors = vectors;
        RootByName = byName;
        VectorByKey = vectorsByKey;
    }

    public IReadOnlyList<ApiRoot> Roots { get; }
    public IReadOnlyList<ApiMethodInfo> Methods { get; }
    public IReadOnlyList<ApiVectorInfo> Vectors { get; }
    public IReadOnlyDictionary<string, ApiRoot> RootByName { get; }
    public IReadOnlyDictionary<string, ApiVectorInfo> VectorByKey { get; }

    public static ApiModel Build(TlSchema api)
    {
        var byRoot = new Dictionary<string, List<TlConstructor>>(StringComparer.Ordinal);
        foreach (var constructor in api.DataConstructors)
        {
            if (PrimitiveRoots.Contains(constructor.Result))
                continue;
            if (!byRoot.TryGetValue(constructor.Result, out var list))
            {
                list = [];
                byRoot.Add(constructor.Result, list);
            }
            list.Add(constructor);
        }

        var roots = new List<ApiRoot>();
        var rootByName = new Dictionary<string, ApiRoot>(StringComparer.Ordinal);
        foreach (var (name, constructors) in byRoot)
        {
            string typeName = CodeText.TypeName(name);
            string className = constructors.Count > 1
                ? (string.Equals(name, "Peer", StringComparison.Ordinal) ? "Peer" : typeName + "Base")
                : typeName;
            var root = new ApiRoot(name, className, constructors);
            roots.Add(root);
            rootByName.Add(name, root);
        }

        var methods = new List<ApiMethodInfo>();
        foreach (var function in api.Functions)
        {
            ValidateFlags(function, function.Name);
            TlField? query = null;
            foreach (var field in function.Fields)
            {
                if (field.Type.Kind != TlKind.Generic)
                    RequireFieldType(field.Type, rootByName, $"{function.Name}.{field.Name}");
                else if (query is null && field.FlagBit is null && function.TypeParameter is not null
                         && field.Type.Name == function.TypeParameter)
                    query = field;
                else
                    throw new SchemaException($"{function.Name}: cannot derive the result decoder from {field.Name}.");
            }
            if (query is null)
            {
                if (function.TypeParameter is not null)
                    throw new SchemaException($"{function.Name}: generic type parameter has no query field.");
            }
            else if (!string.Equals(function.Result, function.TypeParameter, StringComparison.Ordinal))
            {
                throw new SchemaException(
                    $"{function.Name}: generic query result '{function.Result}' does not match {{{function.TypeParameter}:Type}}.");
            }
            TlType result = query?.Type ?? TlSchema.ParseTypeText(function.Result, api.Source);
            if (query is null && !IsSupportedResult(result, rootByName))
                throw new SchemaException($"{function.Name}: unsupported result type {function.Result}.");
            methods.Add(new ApiMethodInfo(function, CodeText.TypeName(function.Name), result, query));
        }

        foreach (var root in roots)
        {
            foreach (var constructor in root.Constructors)
            {
                ValidateFlags(constructor, constructor.Name);
                foreach (var field in constructor.Fields)
                    RequireFieldType(field.Type, rootByName, $"{constructor.Name}.{field.Name}");
            }
        }

        var vectorElements = new Dictionary<string, ApiVectorInfo>(StringComparer.Ordinal);
        void AddVector(TlType type)
        {
            if (type.Kind != TlKind.Vector)
                return;
            TlType element = type.Element!;
            string signature = element.ToString();
            if (!vectorElements.ContainsKey(signature))
                vectorElements.Add(signature, new ApiVectorInfo(element, VectorKey(element)));
        }

        foreach (var root in roots)
        {
            foreach (var constructor in root.Constructors)
            {
                foreach (var field in constructor.Fields)
                    AddVector(field.Type);
            }
        }
        foreach (var method in methods)
        {
            foreach (var field in method.Function.Fields)
                AddVector(field.Type);
            AddVector(method.ResultType);
        }

        var vectors = vectorElements.Values.OrderBy(vector => vector.Key, StringComparer.Ordinal).ToList();
        var vectorsByKey = new Dictionary<string, ApiVectorInfo>(StringComparer.Ordinal);
        foreach (var vector in vectors)
        {
            if (!vectorsByKey.TryAdd(vector.Key, vector))
                throw new SchemaException($"vector element key '{vector.Key}' is ambiguous.");
        }

        ValidateClassNames(roots, methods);
        ComputeMinSizes(roots, rootByName);

        return new ApiModel(roots, methods, vectors, rootByName, vectorsByKey);
    }

    public ApiRoot RequireRoot(string name) =>
        RootByName.TryGetValue(name, out var root)
            ? root
            : throw new SchemaException($"Missing result type '{name}' in the pinned API schema.");

    public static string VectorKey(TlType element) => element.Kind switch
    {
        TlKind.Int => "Int",
        TlKind.Long => "Long",
        TlKind.String => "String",
        TlKind.Bytes => "Bytes",
        TlKind.Named => "N" + CodeText.TypeName(element.Name),
        _ => throw new SchemaException($"Unsupported vector element type {element}."),
    };

    public static string ElementType(ApiModel model, TlType element) => element.Kind switch
    {
        TlKind.Int => "int",
        TlKind.Long => "long",
        TlKind.String => "string",
        TlKind.Bytes => "byte[]",
        TlKind.Named => model.RequireRoot(element.Name).ClassName,
        _ => throw new SchemaException($"Unsupported vector element type {element}."),
    };

    public static string PropertyType(ApiModel model, TlType type, bool optional) => type.Kind switch
    {
        TlKind.Int => optional ? "int?" : "int",
        TlKind.Long => optional ? "long?" : "long",
        TlKind.Double => optional ? "double?" : "double",
        TlKind.String => optional ? "string?" : "string",
        TlKind.Bytes => optional ? "byte[]?" : "byte[]",
        TlKind.Bool => optional ? "bool?" : "bool",
        TlKind.True => "bool",
        TlKind.Generic => "IApiMethod<TResult>",
        TlKind.Vector => ElementType(model, type.Element!) + "[]" + (optional ? "?" : ""),
        TlKind.Named when IsInt256(type) => optional ? "byte[]?" : "byte[]",
        TlKind.Named => model.RequireRoot(type.Name).ClassName + (optional ? "?" : ""),
        _ => throw new SchemaException($"Cannot expose TL type {type} as a property."),
    };

    public static bool IsInt256(TlType type) =>
        type.Kind == TlKind.Named && string.Equals(type.Name, "int256", StringComparison.Ordinal);

    public static bool IsNullableValueType(TlType type) =>
        type.Kind is TlKind.Int or TlKind.Long or TlKind.Double or TlKind.Bool;

    public static bool IsReferenceProperty(TlType type) =>
        type.Kind is TlKind.String or TlKind.Bytes or TlKind.Vector
        || (type.Kind == TlKind.Named && !IsInt256(type));

    public static string PropertyName(string className, TlConstructor constructor, TlField field, bool method)
    {
        string name = CodeText.Pascal(field.Name);
        var reserved = method ? MethodReservedProperties : DtoReservedProperties;
        if (string.Equals(name, className, StringComparison.Ordinal) || reserved.Contains(name))
            name += "Value";
        return name;
    }

    public static void ValidateProperties(string className, TlConstructor constructor, bool method)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var field in constructor.Fields)
        {
            if (field.Type.Kind == TlKind.Flags)
                continue;
            string property = PropertyName(className, constructor, field, method);
            if (!seen.Add(property))
                throw new SchemaException($"{constructor.Name}: property '{property}' is declared twice.");
        }
    }

    private static void ValidateFlags(TlConstructor constructor, string context)
    {
        var declared = new Dictionary<int, int>();
        for (int index = 0; index < constructor.Fields.Count; ++index)
        {
            var field = constructor.Fields[index];
            if (field.Type.Kind != TlKind.Flags)
                continue;
            if (field.FlagBit is not null)
                throw new SchemaException($"{context}.{field.Name}: a flags word cannot be conditional.");
            string expected = FlagsName(field.FlagWord);
            if (!string.Equals(field.Name, expected, StringComparison.Ordinal))
                throw new SchemaException($"{context}.{field.Name}: flag word must be named '{expected}'.");
            if (!declared.TryAdd(field.FlagWord, index))
                throw new SchemaException($"{context}.{field.Name}: flag word is declared twice.");
        }
        for (int index = 0; index < constructor.Fields.Count; ++index)
        {
            var field = constructor.Fields[index];
            if (field.Type.Kind == TlKind.Flags)
                continue;
            if (field.Type.Kind == TlKind.True && field.FlagBit is null)
                throw new SchemaException($"{context}.{field.Name}: unconditional true has no wire form.");
            if (field.FlagBit is not int)
                continue;
            if (!declared.TryGetValue(field.FlagWord, out int flagsIndex))
                throw new SchemaException(
                    $"{context}.{field.Name}: flag word '{FlagsName(field.FlagWord)}' is not declared.");
            if (index < flagsIndex)
                throw new SchemaException($"{context}.{field.Name}: conditional field precedes its flags word.");
        }
    }

    private static string FlagsName(int word) => word == 0 ? "flags" : "flags2";

    private static bool IsSupportedResult(TlType type, IReadOnlyDictionary<string, ApiRoot> roots) => type.Kind switch
    {
        TlKind.Int or TlKind.Long or TlKind.Double or TlKind.String or TlKind.Bytes or TlKind.Bool => true,
        TlKind.Named => roots.ContainsKey(type.Name),
        TlKind.Vector => type.Element!.Kind is TlKind.Int or TlKind.Long or TlKind.String or TlKind.Bytes
            || (type.Element.Kind == TlKind.Named && roots.ContainsKey(type.Element.Name)),
        _ => false,
    };

    private static void RequireFieldType(TlType type, IReadOnlyDictionary<string, ApiRoot> roots, string context)
    {
        switch (type.Kind)
        {
            case TlKind.Int:
            case TlKind.Long:
            case TlKind.Double:
            case TlKind.String:
            case TlKind.Bytes:
            case TlKind.Bool:
            case TlKind.True:
            case TlKind.Flags:
                return;
            case TlKind.Vector:
                TlType element = type.Element!;
                if (element.Kind is TlKind.Int or TlKind.Long or TlKind.String or TlKind.Bytes)
                    return;
                if (element.Kind == TlKind.Named && roots.ContainsKey(element.Name))
                    return;
                throw new SchemaException($"{context}: unsupported vector element {element}.");
            case TlKind.Named:
                if (IsInt256(type) || roots.ContainsKey(type.Name))
                    return;
                throw new SchemaException($"{context}: unknown named type '{type.Name}'.");
            default:
                throw new SchemaException($"{context}: unsupported TL type {type}.");
        }
    }

    private static void ValidateClassNames(IReadOnlyList<ApiRoot> roots, IReadOnlyList<ApiMethodInfo> methods)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (string reserved in ReservedClassNames)
            names.Add(reserved);
        foreach (var root in roots)
        {
            if (!names.Add(root.ClassName))
                throw new SchemaException($"class name '{root.ClassName}' collides with another generated class.");
            if (root.IsPolymorphic)
            {
                foreach (var constructor in root.Constructors)
                {
                    string derived = CodeText.TypeName(constructor.Name);
                    if (string.Equals(derived, root.ClassName, StringComparison.Ordinal))
                        throw new SchemaException($"{constructor.Name}: derived class name equals its base class name.");
                    if (!names.Add(derived))
                        throw new SchemaException($"class name '{derived}' collides with another generated class.");
                }
            }
        }
        foreach (var method in methods)
        {
            if (!names.Add(method.ClassName))
                throw new SchemaException($"class name '{method.ClassName}' collides with another generated class.");
        }
    }

    private static void ComputeMinSizes(IReadOnlyList<ApiRoot> roots, IReadOnlyDictionary<string, ApiRoot> byName)
    {
        foreach (var root in roots)
            root.MinSize = Infinite;
        bool changed = true;
        for (int pass = 0; changed && pass <= roots.Count + 2; ++pass)
        {
            changed = false;
            foreach (var root in roots)
            {
                int best = Infinite;
                foreach (var constructor in root.Constructors)
                {
                    long size = 4;
                    foreach (var field in constructor.Fields)
                    {
                        if (field.Type.Kind == TlKind.Flags)
                            size += 4;
                        else if (field.FlagBit is not null || field.Type.Kind == TlKind.True)
                            continue;
                        else
                        {
                            long minimum = TypeMinSize(field.Type, byName);
                            if (minimum >= Infinite || size + minimum > 1_000_000)
                            {
                                size = Infinite;
                                break;
                            }
                            size += minimum;
                        }
                    }
                    if (size < best)
                        best = (int)size;
                }
                if (best < root.MinSize)
                {
                    root.MinSize = best;
                    changed = true;
                }
            }
        }
        foreach (var root in roots)
            if (root.MinSize >= Infinite)
                root.MinSize = 4;
    }

    private static long TypeMinSize(TlType type, IReadOnlyDictionary<string, ApiRoot> byName) => type.Kind switch
    {
        TlKind.Int => 4,
        TlKind.Long => 8,
        TlKind.Double => 8,
        TlKind.String => 4,
        TlKind.Bytes => 4,
        TlKind.Bool => 4,
        TlKind.Vector => 8,
        TlKind.Named when IsInt256(type) => 32,
        TlKind.Named => byName[type.Name].MinSize,
        _ => Infinite,
    };
}
