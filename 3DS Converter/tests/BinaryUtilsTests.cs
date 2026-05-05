using Xunit;

namespace Tds2Cia.Tests
{
	public class BinaryUtilsTests
	{
		[Theory]
		[InlineData ( 0 , 0x40 , 0 )]
		[InlineData ( 1 , 0x40 , 0x40 )]
		[InlineData ( 0x40 , 0x40 , 0x40 )]
		[InlineData ( 0x41 , 0x40 , 0x80 )]
		[InlineData ( 0x2020 , 0x40 , 0x2040 )]
		[InlineData ( 0x2040 , 0x40 , 0x2040 )]
		public void Align_RoundsUpToBoundary ( long value , long alignment , long expected )
		{
			Assert.Equal ( expected , BinaryUtils.Align ( value , alignment ) );
		}

		[Fact]
		public void U16Be_RoundTrip ()
		{
			Span<byte> buf = stackalloc byte [ 2 ];
			BinaryUtils.WriteU16Be ( buf , 0x1234 );
			Assert.Equal ( 0x12 , buf [ 0 ] );
			Assert.Equal ( 0x34 , buf [ 1 ] );
			Assert.Equal ( ( ushort ) 0x1234 , BinaryUtils.ReadU16Be ( buf ) );
		}

		[Fact]
		public void U32Be_RoundTrip ()
		{
			Span<byte> buf = stackalloc byte [ 4 ];
			BinaryUtils.WriteU32Be ( buf , 0xDEADBEEF );
			Assert.Equal ( 0xDE , buf [ 0 ] );
			Assert.Equal ( 0xEF , buf [ 3 ] );
			Assert.Equal ( 0xDEADBEEFu , BinaryUtils.ReadU32Be ( buf ) );
		}

		[Fact]
		public void U64Be_RoundTrip ()
		{
			Span<byte> buf = stackalloc byte [ 8 ];
			BinaryUtils.WriteU64Be ( buf , 0x0102030405060708 );
			Assert.Equal ( 0x01 , buf [ 0 ] );
			Assert.Equal ( 0x08 , buf [ 7 ] );
			Assert.Equal ( 0x0102030405060708UL , BinaryUtils.ReadU64Be ( buf ) );
		}

		[Fact]
		public void U32Le_OppositeOfBe ()
		{
			Span<byte> be = stackalloc byte [ 4 ];
			Span<byte> le = stackalloc byte [ 4 ];
			BinaryUtils.WriteU32Be ( be , 0xDEADBEEF );
			BinaryUtils.WriteU32Le ( le , 0xDEADBEEF );
			// Mirror of one another
			for ( int i = 0 ; i < 4 ; i++ )
				Assert.Equal ( be [ i ] , le [ 3 - i ] );
		}

		[Fact]
		public void WriteAsciiZ_TruncatesAndPadsWithZeros ()
		{
			Span<byte> buf = stackalloc byte [ 8 ];
			buf.Fill ( 0xAA );
			BinaryUtils.WriteAsciiZ ( buf , "Hi" );
			Assert.Equal ( ( byte ) 'H' , buf [ 0 ] );
			Assert.Equal ( ( byte ) 'i' , buf [ 1 ] );
			for ( int i = 2 ; i < 8 ; i++ )
				Assert.Equal ( 0 , buf [ i ] );
		}

		[Fact]
		public void WriteAsciiZ_TruncatesOversized ()
		{
			Span<byte> buf = stackalloc byte [ 3 ];
			BinaryUtils.WriteAsciiZ ( buf , "Hello" );
			Assert.Equal ( ( byte ) 'H' , buf [ 0 ] );
			Assert.Equal ( ( byte ) 'e' , buf [ 1 ] );
			Assert.Equal ( ( byte ) 'l' , buf [ 2 ] );
		}
	}
}
