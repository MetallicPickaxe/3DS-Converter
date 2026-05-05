namespace Tds2Cia
{
	internal sealed class KeyBundle
	{
		public byte [] CommonKey { get; }
		public string Source { get; }

		private KeyBundle ( byte [] commonKey , string source )
		{
			CommonKey = commonKey;
			Source = source;
		}

		public static KeyBundle Load ( string path )
		{
			if ( !File.Exists ( path ) )
				throw new FileNotFoundException ( $"Key file not found: {path}" );

			var bytes = File.ReadAllBytes ( path );

			// 16 bytes -> raw common key (slot 0).
			if ( bytes.Length == 16 )
				return new KeyBundle ( bytes , "raw 16-byte common key" );

			// 64KB / 32KB -> ARM9 bootrom dump (boot9.bin). Derive common key 0 from KeyX 0x3D.
			if ( bytes.Length is 0x10000 or 0x8000 )
				return LoadFromBoot9 ( bytes , path );

			throw new InvalidDataException (
				$"Unsupported key file size {bytes.Length} bytes. " +
				$"Expected 16 (raw common key) or 32768/65536 (boot9.bin)." );
		}

		// 3DS retail Common Key 0 (eShop). Public, unchanged across all retail consoles.
		// Used as a sanity check that we extracted the right KeyX from boot9.
		private static readonly byte [] ExpectedCommonKey0 =
		{
			0x64, 0xC5, 0xFD, 0x55, 0xDD, 0x3A, 0xD9, 0x88,
			0x32, 0x5B, 0xAA, 0xEC, 0x52, 0x43, 0xDB, 0x98,
		};

		// Public KeyY 0x3D[0] (eShop common key Y), embedded in NATIVE_FIRM/process9 on every console.
		private static readonly byte [] CommonKeyY0 =
		{
			0xD0, 0x7B, 0x33, 0x7F, 0x9C, 0xA4, 0x38, 0x59,
			0x32, 0xA2, 0xE2, 0x57, 0x23, 0x23, 0x2E, 0xB9,
		};

		// KeyX 0x3D offsets seen in known boot9 layouts.
		//   New3DS (and N2DS XL): 0xDA20
		//   Old3DS (legacy 32KB / first half of 64KB): 0x59E0
		private static readonly int [] CandidateKeyXOffsets = { 0xDA20 , 0x59E0 , 0xD9E0 };

		private static KeyBundle LoadFromBoot9 ( byte [] boot9 , string path )
		{
			// Try the known offsets first; fall back to a full scan if none work.
			foreach ( int off in CandidateKeyXOffsets )
			{
				if ( off + 16 > boot9.Length )
					continue;
				byte [] derived = KeyScrambler.Derive ( boot9.AsSpan ( off , 16 ) , CommonKeyY0 );
				if ( derived.AsSpan ().SequenceEqual ( ExpectedCommonKey0 ) )
					return new KeyBundle ( derived , $"boot9.bin ({Path.GetFileName ( path )}, KeyX 0x3D @ 0x{off:X4})" );
			}

			// Full scan as a safety net for unusual layouts.
			for ( int off = 0 ; off + 16 <= boot9.Length ; off++ )
			{
				byte [] derived = KeyScrambler.Derive ( boot9.AsSpan ( off , 16 ) , CommonKeyY0 );
				if ( derived.AsSpan ().SequenceEqual ( ExpectedCommonKey0 ) )
					return new KeyBundle ( derived , $"boot9.bin ({Path.GetFileName ( path )}, KeyX 0x3D @ 0x{off:X4} via scan)" );
			}

			throw new InvalidDataException (
				$"Could not derive common key 0 from {path}. " +
				"The file does not appear to be a usable 3DS boot9.bin." );
		}
	}
}
