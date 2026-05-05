using System.Buffers.Binary;

namespace Tds2Cia
{
	internal static class BinaryUtils
	{
		public static long Align ( long value , long alignment )
		{
			long mask = alignment - 1;
			return ( value + mask ) & ~mask;
		}

		public static int Align ( int value , int alignment )
		{
			int mask = alignment - 1;
			return ( value + mask ) & ~mask;
		}

		public static void WriteU16Be ( Span<byte> dst , ushort value ) =>
			BinaryPrimitives.WriteUInt16BigEndian ( dst , value );

		public static void WriteU32Be ( Span<byte> dst , uint value ) =>
			BinaryPrimitives.WriteUInt32BigEndian ( dst , value );

		public static void WriteU64Be ( Span<byte> dst , ulong value ) =>
			BinaryPrimitives.WriteUInt64BigEndian ( dst , value );

		public static void WriteU16Le ( Span<byte> dst , ushort value ) =>
			BinaryPrimitives.WriteUInt16LittleEndian ( dst , value );

		public static void WriteU32Le ( Span<byte> dst , uint value ) =>
			BinaryPrimitives.WriteUInt32LittleEndian ( dst , value );

		public static void WriteU64Le ( Span<byte> dst , ulong value ) =>
			BinaryPrimitives.WriteUInt64LittleEndian ( dst , value );

		public static ushort ReadU16Be ( ReadOnlySpan<byte> src ) =>
			BinaryPrimitives.ReadUInt16BigEndian ( src );

		public static uint ReadU32Be ( ReadOnlySpan<byte> src ) =>
			BinaryPrimitives.ReadUInt32BigEndian ( src );

		public static ulong ReadU64Be ( ReadOnlySpan<byte> src ) =>
			BinaryPrimitives.ReadUInt64BigEndian ( src );

		public static ushort ReadU16Le ( ReadOnlySpan<byte> src ) =>
			BinaryPrimitives.ReadUInt16LittleEndian ( src );

		public static uint ReadU32Le ( ReadOnlySpan<byte> src ) =>
			BinaryPrimitives.ReadUInt32LittleEndian ( src );

		public static ulong ReadU64Le ( ReadOnlySpan<byte> src ) =>
			BinaryPrimitives.ReadUInt64LittleEndian ( src );

		public static void WriteAsciiZ ( Span<byte> dst , string text )
		{
			dst.Clear ();
			int n = Math.Min ( text.Length , dst.Length );
			for ( int i = 0 ; i < n ; i++ )
				dst [ i ] = ( byte ) text [ i ];
		}
	}
}
