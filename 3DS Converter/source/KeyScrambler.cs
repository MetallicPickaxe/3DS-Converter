using System.Numerics;

namespace Tds2Cia
{
	// 3DS AES key scrambler used for common keys, NCCH keys, etc.
	//   key = (((x <<< 2) XOR y) + C) >>> 41
	// where C = 0x1FF9E9AAC5FE0408024591DC5D52768A (per makerom/aes_keygen.c::ctr_aes_keygen).
	internal static class KeyScrambler
	{
		public static readonly byte [] KeygenConst =
		{
			0x1F, 0xF9, 0xE9, 0xAA, 0xC5, 0xFE, 0x04, 0x08,
			0x02, 0x45, 0x91, 0xDC, 0x5D, 0x52, 0x76, 0x8A,
		};

		public static byte [] Derive ( ReadOnlySpan<byte> keyX , ReadOnlySpan<byte> keyY )
		{
			if ( keyX.Length != 16 || keyY.Length != 16 )
				throw new ArgumentException ( "KeyX and KeyY must each be 16 bytes." );

			Span<byte> xRot = stackalloc byte [ 16 ];
			LRot128 ( keyX , 2 , xRot );

			Span<byte> xy = stackalloc byte [ 16 ];
			Xor128 ( xRot , keyY , xy );

			Span<byte> xyc = stackalloc byte [ 16 ];
			Add128 ( xy , KeygenConst , xyc );

			var result = new byte [ 16 ];
			RRot128 ( xyc , 41 , result );
			return result;
		}

		public static void LRot128 ( ReadOnlySpan<byte> src , int rotBits , Span<byte> dst )
		{
			int rot = ( ( rotBits % 128 ) + 128 ) % 128;
			int byteShift = rot / 8;
			int bitShift = rot % 8;

			for ( int i = 0 ; i < 16 ; i++ )
			{
				byte hi = src [ WrapIndex ( i + byteShift ) ];
				byte lo = src [ WrapIndex ( i + byteShift + 1 ) ];
				dst [ i ] = ( byte ) ( ( bitShift == 0 )
					? hi
					: ( ( hi << bitShift ) | ( lo >> ( 8 - bitShift ) ) ) );
			}
		}

		public static void RRot128 ( ReadOnlySpan<byte> src , int rotBits , Span<byte> dst )
		{
			LRot128 ( src , 128 - ( ( ( rotBits % 128 ) + 128 ) % 128 ) , dst );
		}

		public static void Xor128 ( ReadOnlySpan<byte> a , ReadOnlySpan<byte> b , Span<byte> dst )
		{
			for ( int i = 0 ; i < 16 ; i++ )
				dst [ i ] = ( byte ) ( a [ i ] ^ b [ i ] );
		}

		// Big-endian 128-bit add with wrap-around.
		public static void Add128 ( ReadOnlySpan<byte> a , ReadOnlySpan<byte> b , Span<byte> dst )
		{
			int carry = 0;
			for ( int i = 15 ; i >= 0 ; i-- )
			{
				int sum = a [ i ] + b [ i ] + carry;
				dst [ i ] = ( byte ) ( sum & 0xFF );
				carry = sum >> 8;
			}
		}

		private static int WrapIndex ( int i )
		{
			return ( ( i % 16 ) + 16 ) % 16;
		}
	}
}
