using System.Globalization;

namespace GrapeTD.SchemaGen;

internal static class ApiInventory
{
    public static void Compare(TextWriter output, Manifest previous, Manifest current, TlSchema api)
    {
        output.WriteLine("schema\tkind\tchange\tname\tprevious_id\tcurrent_id");
        CompareSchema(output, "api", TlSchema.Parse(previous.Api.Text, previous.Api.Path), api);
        CompareSchema(output, "mtproto", TlSchema.Parse(previous.MtProto.Text, previous.MtProto.Path),
            TlSchema.Parse(current.MtProto.Text, current.MtProto.Path));
    }

    private static void CompareSchema(TextWriter output, string schema, TlSchema previous, TlSchema current)
    {
        var before = previous.Constructors.ToDictionary(item => (item.IsFunction, item.Name));
        var after = current.Constructors.ToDictionary(item => (item.IsFunction, item.Name));
        foreach (var key in before.Keys.Union(after.Keys)
            .OrderBy(key => key.IsFunction).ThenBy(key => key.Name, StringComparer.Ordinal))
        {
            before.TryGetValue(key, out var old);
            after.TryGetValue(key, out var next);
            if (old is not null && next is not null && SameDeclaration(old, next))
                continue;
            string change = old is null ? "added" : next is null ? "removed" : "changed";
            output.WriteLine($"{schema}\t{(key.IsFunction ? "method" : "constructor")}\t{change}\t{key.Name}\t{Id(old)}\t{Id(next)}");
        }
    }

    private static bool SameDeclaration(TlConstructor a, TlConstructor b)
    {
        if (a.Id != b.Id || a.Result != b.Result || a.TypeParameter != b.TypeParameter ||
            a.Manual != b.Manual || a.Fields.Count != b.Fields.Count)
            return false;
        for (int i = 0; i < a.Fields.Count; ++i)
        {
            var left = a.Fields[i];
            var right = b.Fields[i];
            if (left.Name != right.Name || left.FlagBit != right.FlagBit || left.FlagWord != right.FlagWord ||
                left.Type.ToString() != right.Type.ToString())
                return false;
        }
        return true;
    }

    private static string Id(TlConstructor? item) => item is null ? "-" : $"0x{item.Id:X8}";

    public static void Write(TextWriter output, int layer, TlSchema schema, ApiModel model)
    {
        var methods = model.Methods.ToDictionary(method => method.Function.Name, StringComparer.Ordinal);
        var constructors = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var root in model.Roots)
        {
            foreach (var constructor in root.Constructors)
                constructors.Add(constructor.Name, root.IsPolymorphic ? CodeText.TypeName(constructor.Name) : root.ClassName);
        }

        output.WriteLine("layer\tkind\tfamily\tname\tid\tresult\trepresentation");
        foreach (var declaration in schema.Constructors)
        {
            string kind;
            string representation;
            if (declaration.IsFunction)
            {
                kind = "method";
                representation = methods.TryGetValue(declaration.Name, out var method)
                    ? method.ClassName + (method.Query is null ? "" : "<TResult>")
                    : "-";
            }
            else
            {
                kind = declaration.Result is "Update" or "Updates" ? "update" : "constructor";
                representation = constructors.TryGetValue(declaration.Name, out string? className) ? className : declaration.Name switch
                {
                    "boolFalse" or "boolTrue" => "bool",
                    "true" => "true (flag marker)",
                    "vector" => "T[]",
                    _ => "-",
                };
            }
            int separator = declaration.Name.IndexOf('.');
            string family = separator < 0 ? declaration.Result : declaration.Name[..separator];
            output.WriteLine(string.Create(CultureInfo.InvariantCulture,
                $"{layer}\t{kind}\t{family}\t{declaration.Name}\t0x{declaration.Id:X8}\t{declaration.Result}\t{representation}"));
        }
    }
}
