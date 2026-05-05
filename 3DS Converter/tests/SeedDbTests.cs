using System.Security.Cryptography;

using Xunit;

namespace Tds2Cia.Tests
{
	public class SeedDbTests
	{
		private static byte [] BuildSeedDb ( params (ulong titleId , byte [] seed) [] entries )
		{
			var buf = new byte [ SeedDb.HeaderSize + entries.Length * SeedDb.EntrySize ];
			BinaryUtils.WriteU32Le ( buf.AsSpan ( 0 , 4 ) , ( uint ) entries.Length );
			// header padding stays zero
			for ( int i = 0 ; i < entries.Length ; i++ )
			{
				int o = SeedDb.HeaderSize + i * SeedDb.EntrySize;
				BinaryUtils.WriteU64Le ( buf.AsSpan ( o , 8 ) , entries [ i ].titleId );
				entries [ i ].seed.AsSpan ().CopyTo ( buf.AsSpan ( o + 8 , 16 ) );
				// entry padding stays zero
			}
			return buf;
		}

		[Fact]
		public void Parse_Empty_Works ()
		{
			var bytes = BuildSeedDb ();
			var db = SeedDb.Parse ( bytes , "test" );
			Assert.Equal ( 0 , db.Count );
			Assert.False ( db.TryGetSeed ( 0xDEADBEEFUL , out _ ) );
		}

		[Fact]
		public void Parse_RoundTrips_Multiple_Entries ()
		{
			var seedA = Convert.FromHexString ( "0102030405060708090A0B0C0D0E0F10" );
			var seedB = Convert.FromHexString ( "FFEEDDCCBBAA99887766554433221100" );
			var bytes = BuildSeedDb ( (0x000400000ABCD000UL , seedA) , (0x0004000000123456UL , seedB) );
			var db = SeedDb.Parse ( bytes , "test" );

			Assert.Equal ( 2 , db.Count );
			Assert.True ( db.TryGetSeed ( 0x000400000ABCD000UL , out var a ) );
			Assert.Equal ( seedA , a );
			Assert.True ( db.TryGetSeed ( 0x0004000000123456UL , out var b ) );
			Assert.Equal ( seedB , b );
		}

		[Fact]
		public void Parse_TooSmall_Throws ()
		{
			Assert.Throws<InvalidDataException> ( () => SeedDb.Parse ( new byte [ 5 ] , "test" ) );
		}

		[Fact]
		public void Parse_BadPadding_Throws ()
		{
			var bytes = BuildSeedDb ();
			bytes [ 5 ] = 0x99; // header padding now non-zero
			Assert.Throws<InvalidDataException> ( () => SeedDb.Parse ( bytes , "test" ) );
		}

		[Fact]
		public void Parse_Truncated_Throws ()
		{
			var bytes = BuildSeedDb ( (0x0004000000123456UL , new byte [ 16 ]) );
			Array.Resize ( ref bytes , bytes.Length - 4 ); // chop last 4 bytes
			Assert.Throws<InvalidDataException> ( () => SeedDb.Parse ( bytes , "test" ) );
		}

		[Fact]
		public void VerifySeed_AcceptsCorrectChecksum ()
		{
			var seed = Convert.FromHexString ( "0102030405060708090A0B0C0D0E0F10" );
			ulong programId = 0x000400000ABCD000UL;
			var input = new byte [ 24 ];
			seed.CopyTo ( input , 0 );
			BinaryUtils.WriteU64Le ( input.AsSpan ( 16 , 8 ) , programId );
			var expected = SHA256.HashData ( input ).AsSpan ( 0 , 4 ).ToArray ();
			Assert.True ( SeedDb.VerifySeed ( seed , programId , expected ) );
		}

		[Fact]
		public void VerifySeed_RejectsWrongChecksum ()
		{
			var seed = new byte [ 16 ];
			Assert.False ( SeedDb.VerifySeed ( seed , 0x1UL , new byte [] { 0xAA , 0xBB , 0xCC , 0xDD } ) );
		}

		[Fact]
		public void DeriveSeededKeyY_MatchesSha256Reference ()
		{
			// Pinned: seeded KeyY = SHA-256(originalKeyY || seed)[:16]. Same algorithm
			// ctrtool uses for SeedCrypto-flagged NCCHs.
			var keyY = Convert.FromHexString ( "00112233445566778899AABBCCDDEEFF" );
			var seed = Convert.FromHexString ( "FFEEDDCCBBAA99887766554433221100" );
			var input = new byte [ 32 ];
			keyY.CopyTo ( input , 0 );
			seed.CopyTo ( input , 16 );
			var expected = SHA256.HashData ( input ).AsSpan ( 0 , 16 ).ToArray ();

			var actual = SeedDb.DeriveSeededKeyY ( keyY , seed );
			Assert.Equal ( expected , actual );
			Assert.Equal ( 16 , actual.Length );
		}

		[Fact]
		public void DeriveSeededKeyY_RejectsBadLengths ()
		{
			Assert.Throws<ArgumentException> ( () => SeedDb.DeriveSeededKeyY ( new byte [ 15 ] , new byte [ 16 ] ) );
			Assert.Throws<ArgumentException> ( () => SeedDb.DeriveSeededKeyY ( new byte [ 16 ] , new byte [ 15 ] ) );
		}
	}
}
