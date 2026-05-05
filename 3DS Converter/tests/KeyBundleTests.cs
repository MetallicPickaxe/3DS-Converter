using Xunit;

namespace Tds2Cia.Tests
{
	public class KeyBundleTests : IDisposable
	{
		private readonly string _tmpDir;

		public KeyBundleTests ()
		{
			_tmpDir = Path.Combine ( Path.GetTempPath () , "tds2cia-tests-" + Guid.NewGuid ().ToString ( "N" ) );
			Directory.CreateDirectory ( _tmpDir );
		}

		public void Dispose ()
		{
			try
			{ Directory.Delete ( _tmpDir , recursive: true ); }
			catch { /* best effort */ }
		}

		private string TempPath ( string name ) => Path.Combine ( _tmpDir , name );

		[Fact]
		public void Load_RawCommonKey_ReturnsBytesUnchanged ()
		{
			var raw = Convert.FromHexString ( "000102030405060708090A0B0C0D0E0F" );
			var path = TempPath ( "raw.bin" );
			File.WriteAllBytes ( path , raw );

			var kb = KeyBundle.Load ( path );

			Assert.Equal ( raw , kb.CommonKey );
			Assert.Contains ( "raw 16-byte" , kb.Source );
		}

		[Fact]
		public void Load_MissingFile_Throws ()
		{
			Assert.Throws<FileNotFoundException> ( () => KeyBundle.Load ( TempPath ( "nope.bin" ) ) );
		}

		[Theory]
		[InlineData ( 15 )]
		[InlineData ( 17 )]
		[InlineData ( 100 )]
		[InlineData ( 0x4000 )]   // not a recognized boot9 size
		public void Load_UnsupportedSize_Throws ( int size )
		{
			var path = TempPath ( $"badsize_{size}.bin" );
			File.WriteAllBytes ( path , new byte [ size ] );
			Assert.Throws<InvalidDataException> ( () => KeyBundle.Load ( path ) );
		}

		[Fact]
		public void Load_Boot9Sized_ButNoValidKeyX_Throws ()
		{
			// 64KB of zeros: scrambler will derive non-matching key for every offset.
			var path = TempPath ( "fake_boot9.bin" );
			File.WriteAllBytes ( path , new byte [ 0x10000 ] );
			var ex = Assert.Throws<InvalidDataException> ( () => KeyBundle.Load ( path ) );
			Assert.Contains ( "boot9" , ex.Message );
		}

		[Fact]
		public void Load_Boot9Sized_WithKeyXAt0xDA20_Succeeds ()
		{
			// Construct a synthetic boot9: 64KB of zeros with the public KeyX 0x3D placed at 0xDA20.
			// KeyBundle should detect it via the known-offset fast path and derive common key 0.
			var fake = new byte [ 0x10000 ];
			var keyX = Convert.FromHexString ( "617085719B7CFB316DF4DF2E8362C6E2" );
			Buffer.BlockCopy ( keyX , 0 , fake , 0xDA20 , 16 );

			var path = TempPath ( "synthetic_boot9.bin" );
			File.WriteAllBytes ( path , fake );

			var kb = KeyBundle.Load ( path );

			var expected = Convert.FromHexString ( "64C5FD55DD3AD988325BAAEC5243DB98" );
			Assert.Equal ( expected , kb.CommonKey );
			Assert.Contains ( "0xDA20" , kb.Source );
		}

		[Fact]
		public void Load_Boot9Sized_WithKeyXAtUnusualOffset_FallsBackToScan ()
		{
			// Place KeyX at an offset NOT in the known-offsets list (e.g. 0x4000).
			// KeyBundle should still find it via the full-scan fallback.
			var fake = new byte [ 0x10000 ];
			var keyX = Convert.FromHexString ( "617085719B7CFB316DF4DF2E8362C6E2" );
			Buffer.BlockCopy ( keyX , 0 , fake , 0x4000 , 16 );

			var path = TempPath ( "scan_boot9.bin" );
			File.WriteAllBytes ( path , fake );

			var kb = KeyBundle.Load ( path );

			Assert.Contains ( "scan" , kb.Source );
		}
	}
}
