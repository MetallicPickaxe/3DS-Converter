using Xunit;

namespace Tds2Cia.Tests
{
	public class MetaBuilderTests
	{
		private static DecryptedNcch SampleCxi ( byte [] icon , byte []? deps = null , byte []? coreVer = null , ulong saveSize = 0x20000 ) =>
			new ()
			{
				PartitionBytes = Array.Empty<byte> () ,
				IsCfa = false ,
				DependencyList = deps ?? new byte [ 0x180 ] ,
				CoreVersion = coreVer ?? new byte [] { 0x00 , 0x00 , 0x00 , 0x02 } ,
				SaveDataSize = saveSize ,
				IconBytes = icon ,
			};

		[Fact]
		public void Build_TotalSize_IsFixedPlusIcon ()
		{
			var icon = new byte [ 0x36C0 ];
			new Random ( 0 ).NextBytes ( icon );
			var meta = MetaBuilder.Build ( SampleCxi ( icon ) );
			Assert.NotNull ( meta );
			Assert.Equal ( MetaBuilder.FixedSize + icon.Length , meta!.Length );
		}

		[Fact]
		public void Build_LayoutFollowsCia_metadata_struct ()
		{
			// Pinned: dependencies @ 0x000 (0x180), padding @ 0x180 (0x180),
			// coreVersion @ 0x300 (4), padding @ 0x304 (0xfc), icon @ 0x400.
			var deps = Enumerable.Range ( 0 , 0x180 ).Select ( i => ( byte ) ( i & 0xFF ) ).ToArray ();
			var coreVer = new byte [] { 0xCA , 0xFE , 0xBA , 0xBE };
			var icon = new byte [ 0x100 ];
			for ( int i = 0 ; i < icon.Length ; i++ )
				icon [ i ] = ( byte ) ( i ^ 0x55 );

			var meta = MetaBuilder.Build ( SampleCxi ( icon , deps , coreVer ) )!;

			Assert.Equal ( deps , meta.AsSpan ( 0x000 , 0x180 ).ToArray () );
			// Padding 0x180..0x300 is zero
			for ( int i = 0x180 ; i < 0x300 ; i++ )
				Assert.Equal ( 0 , meta [ i ] );
			Assert.Equal ( coreVer , meta.AsSpan ( 0x300 , 4 ).ToArray () );
			// Padding 0x304..0x400 is zero
			for ( int i = 0x304 ; i < 0x400 ; i++ )
				Assert.Equal ( 0 , meta [ i ] );
			Assert.Equal ( icon , meta.AsSpan ( 0x400 ).ToArray () );
		}

		[Fact]
		public void Build_ReturnsNull_WhenNcchIsCfa ()
		{
			var ncch = new DecryptedNcch
			{
				PartitionBytes = Array.Empty<byte> () ,
				IsCfa = true ,
				DependencyList = new byte [ 0x180 ] ,
				CoreVersion = new byte [ 4 ] ,
				IconBytes = new byte [ 0x100 ] ,
			};
			Assert.Null ( MetaBuilder.Build ( ncch ) );
		}

		[Fact]
		public void Build_ReturnsNull_WhenIconMissing ()
		{
			var ncch = new DecryptedNcch
			{
				PartitionBytes = Array.Empty<byte> () ,
				IsCfa = false ,
				DependencyList = new byte [ 0x180 ] ,
				CoreVersion = new byte [ 4 ] ,
				IconBytes = null ,
			};
			Assert.Null ( MetaBuilder.Build ( ncch ) );
		}

		[Fact]
		public void Build_ReturnsNull_WhenDependenciesMissing ()
		{
			var ncch = new DecryptedNcch
			{
				PartitionBytes = Array.Empty<byte> () ,
				IsCfa = false ,
				DependencyList = null ,
				CoreVersion = new byte [ 4 ] ,
				IconBytes = new byte [ 0x100 ] ,
			};
			Assert.Null ( MetaBuilder.Build ( ncch ) );
		}

		[Fact]
		public void Build_RejectsBadDependencyListSize ()
		{
			var ncch = SampleCxi ( new byte [ 0x100 ] , deps: new byte [ 0x180 - 1 ] );
			Assert.Throws<InvalidDataException> ( () => MetaBuilder.Build ( ncch ) );
		}

		[Fact]
		public void Build_RejectsBadCoreVersionSize ()
		{
			var ncch = SampleCxi ( new byte [ 0x100 ] , coreVer: new byte [ 3 ] );
			Assert.Throws<InvalidDataException> ( () => MetaBuilder.Build ( ncch ) );
		}
	}
}
