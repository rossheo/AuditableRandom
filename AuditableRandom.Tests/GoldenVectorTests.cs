using System.Buffers.Binary;
using System.Security.Cryptography;
using Witness;

namespace Witness.Tests;

/// <summary>
/// docs/AUDIT.md §5의 고정 정답값. 라이브러리와 코드를 공유하지 않는 구현(OpenSSL ChaCha20 + 스펙대로 옮긴
/// xxHash3)으로 계산한 상수다. 다른 테스트는 유도식을 테스트 안에 다시 구현해 비교하므로 코드와 테스트를 함께
/// 바꾸면 통과하지만, 여기서는 값 자체를 못박아 그런 변경도 잡는다.
/// <para>
/// <b>실패하면 기대값을 고치지 말 것.</b> 과거 감사 로그의 재현이 깨졌다는 뜻이다. 명세를 의도적으로 바꾼다면
/// AUDIT.md §5와 §6(버전별 명세 차이)을 함께 갱신해야 한다.
/// </para>
/// 명시 seed 경로와 순수 유도 함수만 쓰므로 Initialize() 없이 독립 실행된다.
/// </summary>
public class GoldenVectorTests
{
	private sealed record Vector(string UserId, Int64 Tick, string Block,
		UInt32 Max6, UInt32 Max2Pow31Plus1, UInt64 Max1E12, UInt64 Max2Pow63Plus1,
		Int64 DoubleNumerator, Int32 SingleNumerator,
		Int32[] Shuffle10, string Fill1000Sha256, string Shuffle1000Sha256);

	/// <summary>0부터 31까지의 바이트.</summary>
	private static readonly byte[] Seed = [.. Enumerable.Range(0, 32).Select(i => (byte)i)];

	private static readonly Vector[] Vectors =
	[
		new("", 639000000000000896L,
			Block: "CE119D57B58A324318752E0DBAC632E30A2BB1766F8BD36E07FC2891CFCE5F7F" +
			       "05D5FDB93894EB52E7097225638735079252485A7787361A566A1306A1242E93",
			Max6: 4u, Max2Pow31Plus1: 205166342u,
			Max1E12: 804956277764UL, Max2Pow63Plus1: 881182732844210545UL,
			DoubleNumerator: 7250401585180998L, SingleNumerator: 13504925,
			Shuffle10: [1, 3, 4, 9, 2, 7, 5, 0, 6, 8],
			Fill1000Sha256: "0BCCB6A0929EDB4BB9DB21619B43812FDC9C9F76F7169634CBFB548F6CDD47C5",
			Shuffle1000Sha256: "C6FADEE5258EE6EF6D2E739E38CC07DA6E4695CB53A47778BF4C67003C6E50BA"),
		new("가", 639000000000000704L,
			Block: "148723A617B1429068E88C1DE4F9B2C301D594030621357319D7BE0B93865606" +
			       "566D2478A0935F4BA7930D3DF02034F12E856F3BA3FA1304ED7DBA1E949E1BA6",
			Max6: 0u, Max2Pow31Plus1: 880035342u,
			Max1E12: 80187061357UL, Max2Pow63Plus1: 3779723017282443617UL,
			DoubleNumerator: 722260839298600L, SingleNumerator: 1345315,
			Shuffle10: [2, 7, 1, 4, 5, 8, 6, 3, 9, 0],
			Fill1000Sha256: "31FB8FB2786EA36F9C4EAABF4D6A203773754E7D75C3E1D18BDDC20AF090EE1D",
			Shuffle1000Sha256: "D972EBA23F2C416AB28071F98E68008797164A674BFAED0213B06B208B6FE095"),
		new("user-1", 639000000000000000L,
			Block: "B03E01ABD7BB9D1D6D53B132F93A0AF06EF54DD40C51A4FCB3142851A5BC2076" +
			       "E5842FD54EF0B4A56D0BF2A87CC4A396AAFFE3B4BAEE27CEF8C3B1D9BD0C956A",
			Max6: 4u, Max2Pow31Plus1: 2090665336u,
			Max1E12: 688446144536UL, Max2Pow63Plus1: 6451991581730672699UL,
			DoubleNumerator: 6200971600000883L, SingleNumerator: 11550209,
			Shuffle10: [4, 8, 1, 5, 0, 2, 9, 3, 7, 6],
			Fill1000Sha256: "7E7A830E7C49739DA5A73D50436F386AFB7BAA09786F1E83A0A2048310847FA1",
			Shuffle1000Sha256: "FE4F2725432495A34EE5EA654736A248EDA66785EF153F8064987B14E214F3A8"),
		new("user-123", 639000000000002240L,
			Block: "D117F5138791F80F79A0AA7D79B1EA6D3F65A0C84F0EBA2AB241EBAEE4A9935B" +
			       "4CA154A5F570604A2ABDD24EB0AFEFF5E7C264CD221FDB00BDE0A68B37A59C0E",
			Max6: 4u, Max2Pow31Plus1: 1020286270u,
			Max1E12: 816771809833UL, Max2Pow63Plus1: 4382096165376161078UL,
			DoubleNumerator: 7356826436825663L, SingleNumerator: 13703157,
			Shuffle10: [9, 0, 6, 2, 5, 1, 7, 3, 4, 8],
			Fill1000Sha256: "D62B38C436765538111C174696B1D44C72978C99791B6F9F1331D5B52954E003",
			Shuffle1000Sha256: "5F106EDF0A7E6DAAF60A6B3AC25AA44740EE90D18F1B0C23A496667BF0A3C195"),
		new("사용자-\uD83D\uDE00", 639000000000000320L,
			Block: "4FB34F901D981E2ACCD09CC7BFECD5795265FA4106EEFDB9C140689EF0F67487" +
			       "E60F951C068444925820A4CAD24506DD9E39508ECACC2F1543F41C93C3518BB8",
			Max6: 1u, Max2Pow31Plus1: 691207456u,
			Max1E12: 311329815563UL, Max2Pow63Plus1: 2968713420477005532UL,
			DoubleNumerator: 2804209682723587L, SingleNumerator: 5223247,
			Shuffle10: [4, 7, 2, 9, 0, 8, 5, 6, 1, 3],
			Fill1000Sha256: "6D32D6A333CFC1323F0596D3FBB13D0007A690FDF7008D518B76B6D222329C24",
			Shuffle1000Sha256: "E336F89D1C1918AA5C41F108269F61FA88C1D1CB6BA265B100950289BE1D74DD"),
		new("counter-wrap-5659844511", 639000000000001408L,
			Block: "2D8F37B841B5F5EE539AAA0C4D08DDCAB28B84EF3303503B9F8C38EEC0708D2A" +
			       "B6BD971FE7EF836E11DBD303A93A588EC6914EF8B038348F9B3C5D93E17DE9FC",
			Max6: 1u, Max2Pow31Plus1: 427927581u,
			Max1E12: 177966577992UL, Max2Pow63Plus1: 5748313273426003605UL,
			DoubleNumerator: 1602980428658366L, SingleNumerator: 2985783,
			Shuffle10: [5, 9, 3, 6, 0, 4, 7, 8, 2, 1],
			Fill1000Sha256: "77E0E38241E931FCD33B06210193E2B5693B6887EB75080C600ACB22C470E876",
			Shuffle1000Sha256: "070289E484A6C10F2537F4BD03DEC3AEC8C128664206EEBFC279C215C4A68BC0"),
	];

	/// <summary>벡터 번호(AUDIT.md §5의 #, 1부터).</summary>
	public static TheoryData<Int32> Numbers => [.. Enumerable.Range(1, Vectors.Length)];

	[Theory]
	[MemberData(nameof(Numbers))]
	public void Keystream_MatchesGolden(Int32 number)
	{
		Vector v = Vectors[number - 1];
		Assert.Equal(v.Block, Convert.ToHexString(AuditableRandom.GetBlockChaCha20(Seed, v.UserId, v.Tick)));

		byte[] fill = new byte[1000];
		AuditableRandom.Fill(Seed, v.UserId, v.Tick, fill);
		Assert.Equal(v.Fill1000Sha256, Convert.ToHexString(SHA256.HashData(fill)));
	}

	[Theory]
	[MemberData(nameof(Numbers))]
	public void DerivedValues_MatchGolden(Int32 number)
	{
		Vector v = Vectors[number - 1];
		byte[] block = AuditableRandom.GetBlockChaCha20(Seed, v.UserId, v.Tick);

		Assert.True(AuditableRandom.TryReduceBlock(block, 6u, out UInt32 max6));
		Assert.Equal(v.Max6, max6);
		Assert.True(AuditableRandom.TryReduceBlock(block, (1u << 31) + 1, out UInt32 max2Pow31Plus1));
		Assert.Equal(v.Max2Pow31Plus1, max2Pow31Plus1);
		Assert.True(AuditableRandom.TryReduceBlock(block, 1_000_000_000_000UL, out UInt64 max1E12));
		Assert.Equal(v.Max1E12, max1E12);
		Assert.True(AuditableRandom.TryReduceBlock(block, (1UL << 63) + 1, out UInt64 max2Pow63Plus1));
		Assert.Equal(v.Max2Pow63Plus1, max2Pow63Plus1);

		// 부동소수 값은 2의 거듭제곱 배율의 정수로 고정한다(반올림이 없어 비트 단위로 같다).
		Assert.Equal(v.DoubleNumerator / 9007199254740992.0, AuditableRandom.DoubleFromBlock(block));
		Assert.Equal(v.SingleNumerator / 16777216.0f, AuditableRandom.SingleFromBlock(block));
	}

	[Theory]
	[MemberData(nameof(Numbers))]
	public void Shuffle_MatchesGolden(Int32 number)
	{
		Vector v = Vectors[number - 1];
		Int32[] ten = [.. Enumerable.Range(0, 10)];
		AuditableRandom.Shuffle(Seed, v.UserId, v.Tick, ten);
		Assert.Equal(v.Shuffle10, ten);

		Int32[] thousand = [.. Enumerable.Range(0, 1000)];
		AuditableRandom.Shuffle(Seed, v.UserId, v.Tick, thousand);
		byte[] bytes = new byte[4 * thousand.Length];
		for (Int32 i = 0; i < thousand.Length; i++)
			BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(i * 4), thousand[i]);
		Assert.Equal(v.Shuffle1000Sha256, Convert.ToHexString(SHA256.HashData(bytes)));
	}

	/// <summary>공개 재현 API가 같은 정답값을 내는지 확인한다.</summary>
	[Theory]
	[MemberData(nameof(Numbers))]
	public void AuditReplay_MatchesGolden(Int32 number)
	{
		Vector v = Vectors[number - 1];
		(string u, Int64 t) = (v.UserId, v.Tick);
		byte[] block = Convert.FromHexString(v.Block);

		Assert.Equal(BinaryPrimitives.ReadUInt32BigEndian(block), AuditReplay.NextUInt32(Seed, u, t));
		Assert.Equal(BinaryPrimitives.ReadInt32BigEndian(block), AuditReplay.NextInt32(Seed, u, t));
		Assert.Equal(BinaryPrimitives.ReadUInt64BigEndian(block), AuditReplay.NextUInt64(Seed, u, t));
		Assert.Equal(BinaryPrimitives.ReadInt64BigEndian(block), AuditReplay.NextInt64(Seed, u, t));

		Assert.Equal(v.Max6, AuditReplay.NextUInt32(Seed, u, t, 6u));
		Assert.Equal((Int32)v.Max6, AuditReplay.NextInt32(Seed, u, t, 6));
		Assert.Equal((Int32)v.Max6 - 3, AuditReplay.NextInt32(Seed, u, t, -3, 3));
		Assert.Equal(v.Max6 + 10, AuditReplay.NextUInt32(Seed, u, t, 10u, 16u));
		// 폭이 Int32/Int64 범위를 넘는 구간(2^31+1, 2^63+1)까지 확인한다.
		Assert.Equal(v.Max2Pow31Plus1, AuditReplay.NextUInt32(Seed, u, t, (1u << 31) + 1));
		Assert.Equal((Int32)(v.Max2Pow31Plus1 - 2L), AuditReplay.NextInt32(Seed, u, t, -2, Int32.MaxValue));
		Assert.Equal(v.Max1E12, AuditReplay.NextUInt64(Seed, u, t, 1_000_000_000_000UL));
		Assert.Equal((Int64)v.Max1E12, AuditReplay.NextInt64(Seed, u, t, 1_000_000_000_000L));
		Assert.Equal(v.Max2Pow63Plus1, AuditReplay.NextUInt64(Seed, u, t, (1UL << 63) + 1));
		Assert.Equal(unchecked((Int64)(v.Max2Pow63Plus1 - 2)), AuditReplay.NextInt64(Seed, u, t, -2, Int64.MaxValue));

		Assert.Equal(v.DoubleNumerator / 9007199254740992.0, AuditReplay.NextDouble(Seed, u, t));
		Assert.Equal(v.SingleNumerator / 16777216.0f, AuditReplay.NextSingle(Seed, u, t));
		Assert.Equal(v.Max6 < 2, AuditReplay.Hits(Seed, u, t, 2, 6));
		Assert.Equal(v.DoubleNumerator / 9007199254740992.0 < 0.5, AuditReplay.Hits(Seed, u, t, 0.5));
	}

	/// <summary>모든 워드가 거부되면 false를 돌려, 생성 경로가 새 tick으로 재시도하게 해야 한다.</summary>
	[Fact]
	public void TryReduceBlock_AllWordsRejected_ReturnsFalse()
	{
		// raw=0이면 low=0이라, 2의 거듭제곱이 아닌 범위에서는 항상 거부된다.
		byte[] zeros = new byte[64];
		Assert.False(AuditableRandom.TryReduceBlock(zeros, 6u, out UInt32 _));
		Assert.False(AuditableRandom.TryReduceBlock(zeros, 6UL, out UInt64 _));
	}
}
