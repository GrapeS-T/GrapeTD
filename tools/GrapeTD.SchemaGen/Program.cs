using System.Text;

namespace GrapeTD.SchemaGen;

internal sealed class UsageException(string message) : Exception(message);

internal static class Program
{
    private const string ApiOutput = "src/GrapeTD.Api.Schema/Generated/ApiSchema.g.cs";
    private const string MtProtoOutput = "src/GrapeTD.MtProto.Schema/Generated/MtProtoSchema.g.cs";

    private static int Main(string[] args)
    {
        Options options;
        try
        {
            options = Options.Parse(args);
        }
        catch (UsageException error)
        {
            Console.Error.WriteLine(error.Message);
            Console.Error.WriteLine("Run with --help for usage.");
            return 2;
        }

        if (options.ShowHelp)
        {
            PrintHelp();
            return 0;
        }

        try
        {
            string root = ResolveRoot(options.Root);
            Manifest manifest = Manifest.Load(root);
            TlSchema api = TlSchema.Parse(manifest.Api.Text, manifest.Api.Path);
            if (options.CompareRoot is { } compareRoot)
            {
                var previous = Manifest.Load(ResolveRoot(compareRoot));
                ApiInventory.Compare(Console.Out, previous, manifest, api);
                return 0;
            }

            if (options.Inventory)
            {
                ApiInventory.Write(Console.Out, manifest.Layer, api, ApiModel.Build(api));
                return 0;
            }

            TlSchema mtproto = TlSchema.Parse(manifest.MtProto.Text, manifest.MtProto.Path);
            uint vectorId = ApiEmitter.RequireVectorId(api);
            var outputs = new[]
            {
                new GeneratedFile(ApiOutput, ApiEmitter.Emit(manifest, api)),
                new GeneratedFile(MtProtoOutput, MtProtoEmitter.Emit(manifest, mtproto, vectorId)),
            };
            return options.Check ? Check(root, outputs) : Write(root, outputs);
        }
        catch (SchemaException error)
        {
            Console.Error.WriteLine($"schema generation failed: {error.Message}");
            return 1;
        }
        catch (IOException error)
        {
            Console.Error.WriteLine($"schema generation failed: {error.Message}");
            return 1;
        }
        catch (UnauthorizedAccessException error)
        {
            Console.Error.WriteLine($"schema generation failed: {error.Message}");
            return 1;
        }
    }

    private static int Check(string root, IReadOnlyList<GeneratedFile> outputs)
    {
        int failures = 0;
        var expectedPaths = new HashSet<string>(StringComparer.Ordinal);
        foreach (var output in outputs)
        {
            string path = Path.GetFullPath(Path.Combine(root, output.RelativePath));
            expectedPaths.Add(path);
            if (!File.Exists(path))
            {
                Console.Error.WriteLine($"missing {output.RelativePath}");
                ++failures;
                continue;
            }
            string actual = File.ReadAllText(path);
            if (!string.Equals(actual, output.Content, StringComparison.Ordinal))
            {
                Console.Error.WriteLine($"stale {output.RelativePath}");
                ++failures;
            }
            else
            {
                Console.WriteLine($"ok {output.RelativePath}");
            }
        }

        foreach (string directory in outputs.Select(output =>
                     Path.GetDirectoryName(Path.GetFullPath(Path.Combine(root, output.RelativePath)))!)
                 .Distinct(StringComparer.Ordinal))
        {
            if (!Directory.Exists(directory))
                continue;
            foreach (string file in Directory.EnumerateFiles(directory, "*.g.cs", SearchOption.TopDirectoryOnly))
            {
                if (expectedPaths.Contains(Path.GetFullPath(file)))
                    continue;
                Console.Error.WriteLine($"unexpected generated file {Path.GetRelativePath(root, file)}");
                ++failures;
            }
        }

        return failures == 0 ? 0 : 1;
    }

    private static int Write(string root, IReadOnlyList<GeneratedFile> outputs)
    {
        int written = 0;
        foreach (var output in outputs)
        {
            string path = Path.Combine(root, output.RelativePath);
            if (File.Exists(path) && string.Equals(File.ReadAllText(path), output.Content, StringComparison.Ordinal))
                continue;
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, output.Content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            Console.WriteLine($"generated {output.RelativePath}");
            ++written;
        }
        if (written == 0)
            Console.WriteLine("Generated sources are up to date.");
        return 0;
    }

    private static string ResolveRoot(string? explicitRoot)
    {
        if (explicitRoot is not null)
        {
            string full = Path.GetFullPath(explicitRoot);
            if (!File.Exists(Path.Combine(full, "schemas", "manifest.json")))
                throw new SchemaException($"'{full}' does not contain schemas/manifest.json.");
            return full;
        }

        foreach (string start in new[] { Environment.CurrentDirectory, AppContext.BaseDirectory })
        {
            var directory = new DirectoryInfo(start);
            while (directory is not null)
            {
                if (File.Exists(Path.Combine(directory.FullName, "schemas", "manifest.json")))
                    return directory.FullName;
                directory = directory.Parent;
            }
        }
        throw new SchemaException("Could not find schemas/manifest.json; pass --root <repository>.");
    }

    private static void PrintHelp()
    {
        Console.WriteLine("""
            Usage: GrapeTD.SchemaGen [--check | --inventory | --compare <previous-repository>] [--root <repository>]

            Verifies schemas/manifest.json (size, SHA-256 and git blob SHA-1 of every pinned
            schema) and regenerates:
              src/GrapeTD.Api.Schema/Generated/ApiSchema.g.cs
              src/GrapeTD.MtProto.Schema/Generated/MtProtoSchema.g.cs

            Without --check the tool writes only files whose content changed. With --check it
            verifies that the checked-in generated sources match the pinned inputs and that no
            extra *.g.cs files exist in the generated directories.
            With --inventory it prints the pinned API methods, constructors and updates as TSV.
            With --compare it reports added, removed and changed declarations from both verified schemas.

            Exit codes: 0 success, 1 invalid inputs or stale generated sources, 2 usage error.
            """);
    }

    private sealed record GeneratedFile(string RelativePath, string Content);

    private sealed class Options
    {
        public bool Check { get; private set; }
        public bool Inventory { get; private set; }
        public string? CompareRoot { get; private set; }
        public bool ShowHelp { get; private set; }
        public string? Root { get; private set; }

        public static Options Parse(string[] args)
        {
            var options = new Options();
            for (int index = 0; index < args.Length; ++index)
            {
                string argument = args[index];
                switch (argument)
                {
                    case "--check":
                        options.Check = true;
                        break;
                    case "--inventory":
                        options.Inventory = true;
                        break;
                    case "--compare":
                        if (index + 1 >= args.Length || args[index + 1].StartsWith('-'))
                            throw new UsageException("--compare requires a previous repository path.");
                        options.CompareRoot = args[++index];
                        break;
                    case "--help" or "-h":
                        options.ShowHelp = true;
                        break;
                    case "--root":
                        if (index + 1 >= args.Length)
                            throw new UsageException("--root requires a repository path.");
                        options.Root = args[++index];
                        break;
                    default:
                        if (argument.StartsWith("--root=", StringComparison.Ordinal))
                        {
                            options.Root = argument["--root=".Length..];
                            if (options.Root.Length == 0)
                                throw new UsageException("--root requires a repository path.");
                            break;
                        }
                        throw new UsageException($"Unknown argument '{argument}'.");
                }
            }
            if ((options.Check ? 1 : 0) + (options.Inventory ? 1 : 0) + (options.CompareRoot is null ? 0 : 1) > 1)
                throw new UsageException("--check, --inventory and --compare are mutually exclusive.");
            return options;
        }
    }
}
