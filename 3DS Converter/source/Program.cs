using System;
using System.Collections.Generic;
using System.Linq;

namespace Tds2Cia;

internal static class Program
{
    private static int Main(string[] args) => Cli.Run(args);
}

internal static class Cli
{
    public static int Run(string[] args)
    {
        try
        {
            var parsed = Parse(args, out bool helpRequested);
            if (helpRequested) return 0;
            if (parsed is null) return 1;

            var keys = KeyBundle.Load(parsed.KeyPath);
            if (parsed.Verbose)
                Console.WriteLine($"[KEY] Loaded common key 0 from {keys.Source}");

            SeedDb? seedDb = null;
            if (parsed.SeedDbPath is { Length: > 0 })
            {
                seedDb = SeedDb.Load(parsed.SeedDbPath);
                if (parsed.Verbose)
                    Console.WriteLine($"[KEY] Loaded {seedDb.Count} seed(s) from {seedDb.Source}");
            }

            CciToCiaConverter.Run(new ConverterOptions
            {
                InputPath = parsed.InputPath,
                OutputPath = parsed.OutputPath,
                Keys = keys,
                SeedDb = seedDb,
                EncryptContent = parsed.EncryptContent,
                DecryptNcch = parsed.DecryptNcch,
                IncludeUpdate = parsed.IncludeUpdate,
                CommonKeyId = parsed.CommonKeyId,
                Verbose = parsed.Verbose,
            });
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            if (Environment.GetEnvironmentVariable("TDS2CIA_TRACE") == "1")
                Console.Error.WriteLine(ex);
            return 2;
        }
    }

    private sealed class Parsed
    {
        public required string InputPath { get; init; }
        public required string OutputPath { get; init; }
        public required string KeyPath { get; init; }
        public string? SeedDbPath { get; init; }
        public bool EncryptContent { get; init; } = false;
        public bool DecryptNcch { get; init; } = true;
        public bool IncludeUpdate { get; init; } = false;
        public byte CommonKeyId { get; init; } = 0;
        public bool Verbose { get; init; } = true;
    }

    private static Parsed? Parse(string[] args, out bool helpRequested)
    {
        helpRequested = false;
        if (args.Length == 0 || args.Any(a => a is "-h" or "--help"))
        {
            PrintUsage();
            helpRequested = args.Any(a => a is "-h" or "--help");
            return null;
        }

        string? input = null;
        string? output = null;
        string? key = null;
        string? seedDbPath = null;
        // Default: no CIA-level title-key encryption. Matches the convention of
        // known-good homebrew CIAs (content flags = 0x0000, content stored verbatim).
        // Opt in with --encrypt for eShop-style CIAs.
        bool encrypt = false;
        // Default ON: NCCH decryption + NoCrypto flag set. The system installs and
        // runs the title without ever needing NCCH crypto at runtime.
        bool decryptNcch = true;
        bool includeUpdate = false;
        byte commonKeyId = 0;
        bool verbose = true;

        var positional = new List<string>();
        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            switch (a)
            {
                case "--key":
                    if (++i >= args.Length) throw new ArgumentException("--key requires a path");
                    key = args[i];
                    break;
                case "--seeddb":
                    if (++i >= args.Length) throw new ArgumentException("--seeddb requires a path");
                    seedDbPath = args[i];
                    break;
                case "--encrypt":
                    encrypt = true;
                    decryptNcch = false;  // can't combine the two
                    break;
                case "--no-encrypt":
                    encrypt = false;
                    break;
                case "--no-decrypt":
                    decryptNcch = false;
                    break;
                case "--include-update":
                    includeUpdate = true;
                    break;
                case "--common-key-id":
                    if (++i >= args.Length) throw new ArgumentException("--common-key-id requires a value");
                    commonKeyId = byte.Parse(args[i]);
                    break;
                case "--quiet":
                case "-q":
                    verbose = false;
                    break;
                default:
                    if (a.StartsWith("--")) throw new ArgumentException($"Unknown option: {a}");
                    positional.Add(a);
                    break;
            }
        }

        if (positional.Count != 2)
            throw new ArgumentException($"Expected 2 positional args (input output), got {positional.Count}.");
        input = positional[0];
        output = positional[1];
        if (key is null) throw new ArgumentException("--key is required.");

        return new Parsed
        {
            InputPath = input,
            OutputPath = output,
            KeyPath = key,
            SeedDbPath = seedDbPath,
            EncryptContent = encrypt,
            DecryptNcch = decryptNcch,
            IncludeUpdate = includeUpdate,
            CommonKeyId = commonKeyId,
            Verbose = verbose,
        };
    }

    private static void PrintUsage()
    {
        Console.WriteLine("3ds2cia - convert .3ds (CCI) ROM image to .cia archive");
        Console.WriteLine();
        Console.WriteLine("Usage:");
        Console.WriteLine("  3ds2cia <input.3ds> <output.cia> --key <key.bin> [options]");
        Console.WriteLine();
        Console.WriteLine("Required:");
        Console.WriteLine("  --key <path>            16-byte common key (slot 0) OR a 64KB boot9.bin dump");
        Console.WriteLine("                          (KeyX 0x3D is auto-extracted).");
        Console.WriteLine();
        Console.WriteLine("Conditional:");
        Console.WriteLine("  --seeddb <path>         Path to seeddb.bin from your console -- required only");
        Console.WriteLine("                          for titles using NCCH SeedCrypto (firmware >= 9.6).");
        Console.WriteLine("                          Find it on SD: Nintendo 3DS/{ID0}/{ID1}/dbs/seeddb.bin");
        Console.WriteLine();
        Console.WriteLine("Options:");
        Console.WriteLine("  --encrypt               eShop-style: AES-CBC encrypt content with a random title");
        Console.WriteLine("                          key (encrypted by the common key into the ticket).");
        Console.WriteLine("                          Disables NCCH decryption.");
        Console.WriteLine("  --no-encrypt            Force no-encrypt (default).");
        Console.WriteLine("  --no-decrypt            Skip NCCH decryption (passthrough encrypted NCCH content).");
        Console.WriteLine("                          Default is to decrypt NCCH and set NoCrypto flag.");
        Console.WriteLine("  --include-update        Include update partitions (index 6/7) in the CIA.");
        Console.WriteLine("  --common-key-id <0-5>   Override the ticket common key index (default: 0).");
        Console.WriteLine("  -q, --quiet             Suppress progress output.");
        Console.WriteLine("  -h, --help              Show this help.");
    }
}
