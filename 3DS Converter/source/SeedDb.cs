using System.Security.Cryptography;

namespace Tds2Cia
{
	// Parses a 3DS seeddb.bin file (the per-console seed database used by NCCH
	// SeedCrypto, introduced in firmware 9.6). Each entry maps a title's programId
	// to a 16-byte seed; the seed is then mixed into the NCCH KeyY for secondary
	// key derivation. The system file lives at:
	//   SD:/Nintendo 3DS/{ID0}/{ID1}/dbs/seeddb.bin
	//
	// File format (per ctrtool/KeyBag.h, verified against deployed seeddb.bin):
	//   0x000  u32 LE  n_entries
	//   0x004  12 B    padding (zero)
	//   0x010  Nx0x20  entries:
	//                     0x00  u64 LE  titleId
	//                     0x08  16 B    seed
	//                     0x18  8 B     padding
	internal sealed class SeedDb
	{
		public const int HeaderSize = 0x10;
		public const int EntrySize = 0x20;

		private readonly Dictionary<ulong , byte []> _seeds;
		public string Source { get; }
		public int Count => _seeds.Count;

		private SeedDb ( Dictionary<ulong , byte []> seeds , string source )
		{
			_seeds = seeds;
			Source = source;
		}

		public static SeedDb Load ( string path )
		{
			if ( !File.Exists ( path ) )
				throw new FileNotFoundException ( $"seeddb file not found: {path}" );
			var bytes = File.ReadAllBytes ( path );
			return Parse ( bytes , Path.GetFileName ( path ) );
		}

		public static SeedDb Parse ( byte [] bytes , string sourceLabel )
		{
			if ( bytes.Length < HeaderSize )
				throw new InvalidDataException ( $"seeddb too small ({bytes.Length} bytes)." );
			uint nEntries = BinaryUtils.ReadU32Le ( bytes.AsSpan ( 0 , 4 ) );
			// Validate header padding is zero (catches files with unrecognized variations).
			for ( int i = 4 ; i < HeaderSize ; i++ )
			{
				if ( bytes [ i ] != 0 )
					throw new InvalidDataException ( $"seeddb header padding non-zero at +0x{i:X}." );
			}
			long expected = HeaderSize + ( long ) nEntries * EntrySize;
			if ( bytes.Length < expected )
				throw new InvalidDataException (
					$"seeddb truncated: header says {nEntries} entries (expected size 0x{expected:X}), file is 0x{bytes.Length:X}." );

			var seeds = new Dictionary<ulong , byte []> ( capacity: ( int ) nEntries );
			for ( int i = 0 ; i < nEntries ; i++ )
			{
				int eOff = HeaderSize + i * EntrySize;
				ulong titleId = BinaryUtils.ReadU64Le ( bytes.AsSpan ( eOff , 8 ) );
				var seed = bytes.AsSpan ( eOff + 8 , 16 ).ToArray ();
				seeds [ titleId ] = seed;
			}
			return new SeedDb ( seeds , sourceLabel );
		}

		public bool TryGetSeed ( ulong programId , out byte [] seed )
		{
			return _seeds.TryGetValue ( programId , out seed! );
		}

		// Verifies the seed matches the NCCH header's seed_checksum field:
		//   seed_checksum == SHA-256(seed || programId_LE_bytes)[:4]
		// Throws if the seed is wrong (a guard against silent corrupt-output bugs).
		public static bool VerifySeed ( ReadOnlySpan<byte> seed , ulong programId , ReadOnlySpan<byte> seedChecksum4 )
		{
			Span<byte> hashInput = stackalloc byte [ 16 + 8 ];
			seed.CopyTo ( hashInput );
			BinaryUtils.WriteU64Le ( hashInput.Slice ( 16 , 8 ) , programId );
			Span<byte> hash = stackalloc byte [ 32 ];
			SHA256.HashData ( hashInput , hash );
			return hash.Slice ( 0 , 4 ).SequenceEqual ( seedChecksum4 );
		}

		// Computes the seeded NCCH KeyY: SHA-256(originalKeyY || seed)[:16].
		public static byte [] DeriveSeededKeyY ( ReadOnlySpan<byte> originalKeyY , ReadOnlySpan<byte> seed )
		{
			if ( originalKeyY.Length != 16 )
				throw new ArgumentException ( "KeyY must be 16 bytes." );
			if ( seed.Length != 16 )
				throw new ArgumentException ( "Seed must be 16 bytes." );
			Span<byte> input = stackalloc byte [ 32 ];
			originalKeyY.CopyTo ( input );
			seed.CopyTo ( input.Slice ( 16 , 16 ) );
			Span<byte> hash = stackalloc byte [ 32 ];
			SHA256.HashData ( input , hash );
			return hash.Slice ( 0 , 16 ).ToArray ();
		}
	}
}
