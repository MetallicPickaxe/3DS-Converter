using Xunit;

namespace Tds2Cia.Tests
{
	public class KeyScramblerTests
	{
		[Fact]
		public void LRot128_ZeroBits_IsIdentity ()
		{
			var src = Enumerable.Range ( 0 , 16 ).Select ( i => ( byte ) i ).ToArray ();
			var dst = new byte [ 16 ];
			KeyScrambler.LRot128 ( src , 0 , dst );
			Assert.Equal ( src , dst );
		}

		[Theory]
		[InlineData ( 1 )]
		[InlineData ( 2 )]
		[InlineData ( 7 )]
		[InlineData ( 8 )]
		[InlineData ( 41 )]
		[InlineData ( 63 )]
		[InlineData ( 87 )]
		[InlineData ( 127 )]
		public void LRot_RRot_AreInverse ( int rot )
		{
			var src = new byte [ 16 ];
			new Random ( 42 ).NextBytes ( src );

			var rotated = new byte [ 16 ];
			KeyScrambler.LRot128 ( src , rot , rotated );

			var unrotated = new byte [ 16 ];
			KeyScrambler.RRot128 ( rotated , rot , unrotated );

			Assert.Equal ( src , unrotated );
		}

		[Fact]
		public void LRot128_OneBit_LeftShifts ()
		{
			// 0x01 followed by 15 zeros, rotated left by 1 -> 0x02 followed by 15 zeros
			var src = new byte [ 16 ];
			src [ 0 ] = 0x01;
			var dst = new byte [ 16 ];
			KeyScrambler.LRot128 ( src , 1 , dst );
			Assert.Equal ( 0x02 , dst [ 0 ] );
			for ( int i = 1 ; i < 16 ; i++ )
				Assert.Equal ( 0 , dst [ i ] );
		}

		[Fact]
		public void LRot128_FullRotation_IsIdentity ()
		{
			var src = new byte [ 16 ];
			new Random ( 7 ).NextBytes ( src );
			var dst = new byte [ 16 ];
			KeyScrambler.LRot128 ( src , 128 , dst );
			Assert.Equal ( src , dst );
		}

		[Fact]
		public void Xor128_WithSelf_IsZero ()
		{
			var a = new byte [ 16 ];
			new Random ( 1 ).NextBytes ( a );
			var dst = new byte [ 16 ];
			KeyScrambler.Xor128 ( a , a , dst );
			Assert.All ( dst , b => Assert.Equal ( 0 , b ) );
		}

		[Fact]
		public void Xor128_WithZero_IsIdentity ()
		{
			var a = new byte [ 16 ];
			new Random ( 2 ).NextBytes ( a );
			var z = new byte [ 16 ];
			var dst = new byte [ 16 ];
			KeyScrambler.Xor128 ( a , z , dst );
			Assert.Equal ( a , dst );
		}

		[Fact]
		public void Add128_WithZero_IsIdentity ()
		{
			var a = new byte [ 16 ];
			new Random ( 3 ).NextBytes ( a );
			var z = new byte [ 16 ];
			var dst = new byte [ 16 ];
			KeyScrambler.Add128 ( a , z , dst );
			Assert.Equal ( a , dst );
		}

		[Fact]
		public void Add128_OnePlusOne_IsTwo ()
		{
			// big-endian byte 15 is the LSB
			var one = new byte [ 16 ];
			one [ 15 ] = 0x01;
			var dst = new byte [ 16 ];
			KeyScrambler.Add128 ( one , one , dst );
			for ( int i = 0 ; i < 15 ; i++ )
				Assert.Equal ( 0 , dst [ i ] );
			Assert.Equal ( 0x02 , dst [ 15 ] );
		}

		[Fact]
		public void Add128_CarryAcrossBytes ()
		{
			// 0x00FF + 0x0001 = 0x0100
			var a = new byte [ 16 ];
			a [ 14 ] = 0x00;
			a [ 15 ] = 0xFF;
			var b = new byte [ 16 ];
			b [ 15 ] = 0x01;
			var dst = new byte [ 16 ];
			KeyScrambler.Add128 ( a , b , dst );
			Assert.Equal ( 0x01 , dst [ 14 ] );
			Assert.Equal ( 0x00 , dst [ 15 ] );
		}

		[Fact]
		public void Add128_FullWrap ()
		{
			// (2^128 - 1) + 1 wraps to 0
			var max = new byte [ 16 ];
			for ( int i = 0 ; i < 16 ; i++ )
				max [ i ] = 0xFF;
			var one = new byte [ 16 ];
			one [ 15 ] = 0x01;
			var dst = new byte [ 16 ];
			KeyScrambler.Add128 ( max , one , dst );
			Assert.All ( dst , b => Assert.Equal ( 0 , b ) );
		}

		[Fact]
		public void Derive_ProducesPublicCommonKey0_FromKnownVectors ()
		{
			// Public 3DS retail KeyX 0x3D (same on every retail console; baked into ARM9 boot ROM).
			// KeyY 0x3D[0] is the eShop common key Y, embedded in NATIVE_FIRM/process9.
			// Derived value is the public retail common key 0 used to encrypt CIA title keys.
			// These are public constants -- they appear in the makerom prod.h header included with this repo's reference source.
			var keyX = Convert.FromHexString ( "617085719B7CFB316DF4DF2E8362C6E2" );
			var keyY = Convert.FromHexString ( "D07B337F9CA4385932A2E25723232EB9" );
			var expected = Convert.FromHexString ( "64C5FD55DD3AD988325BAAEC5243DB98" );

			var derived = KeyScrambler.Derive ( keyX , keyY );

			Assert.Equal ( expected , derived );
		}

		[Fact]
		public void Derive_RejectsWrongLength ()
		{
			Assert.Throws<ArgumentException> ( () => KeyScrambler.Derive ( new byte [ 15 ] , new byte [ 16 ] ) );
			Assert.Throws<ArgumentException> ( () => KeyScrambler.Derive ( new byte [ 16 ] , new byte [ 15 ] ) );
		}
	}
}
