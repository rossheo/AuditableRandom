using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using Witness;
using Xunit.Abstractions;

namespace Witness.Tests;

/// <summary>
/// 자체 구현한 ChaCha20 블록 함수가 RFC 8439 표준과 정합한지 보장한다.
/// (이 KAT가 깨지면 ChaCha20Block 구현이 표준에서 벗어난 것이다.)
/// </summary>
public class ChaCha20BlockTests
{
	[Fact]
	public void Rfc8439_Section232_BlockFunction_Kat()
	{
		// RFC 8439 §2.3.2: key=00..1f, nonce=00:00:00:09:00:00:00:4a:00:00:00:00, counter=1
		byte[] key = new byte[32];
		for (Int32 i = 0; i < 32; i++)
			key[i] = (byte)i;
		byte[] nonce = [0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00];

		byte[] block = new byte[64];
		AuditableRandom.ChaCha20Block(key, nonce, 1, block);

		Assert.Equal(
			"10F1E7E4D13B5915500FDD1FA32071C4" +
			"C7D1F4C733C068030422AA9AC3D46C4E" +
			"D2826446079FAA0914C2D705D98B02A2" +
			"B5129CD1DE164EB9CBD083E8A2503C4E",
			Convert.ToHexString(block));
	}
}

/// <summary>
/// 공개 API(GetBlockChaCha20)를 통과하는 결과를 박제해 재현성을 고정한다.
/// tick 인코딩 + xxHash3(userId) + ChaCha20 블록 전체 파이프라인을 한 번에 동결하므로,
/// 이후 어느 단계가 바뀌어도(감사 재현이 깨지는 변경) 이 테스트가 잡아낸다.
/// 기대값은 검증된 현재 구현으로 실측해 박은 골든 벡터다.
/// </summary>
public class ReproducibilityTests
{
	// 고정 시드(0xA0..0xBF) — 명시 시드 overload는 전역 Initialize와 무관하다.
	private static byte[] Seed()
	{
		byte[] s = new byte[32];
		for (Int32 i = 0; i < 32; i++)
			s[i] = (byte)(0xA0 + i);
		return s;
	}

	private const Int64 FixedTick = 0x0123456789ABCDEFL;

	[Fact]
	public void GoldenVector_WithUserId()
	{
		byte[] block = AuditableRandom.GetBlockChaCha20(Seed(), "user-0000000000000001", FixedTick);
		Assert.Equal(
			"51632928383C65D8E9C1569AF2FDD8F04E59130F4695342E7E29812CF4D560DD" +
			"B19A87B4906A1EEE40967FA3DD1665D8E115DD3B88D5803E9999CEA1F7EA64A2",
			Convert.ToHexString(block));
	}

	[Fact]
	public void GoldenVector_EmptyUserId()
	{
		byte[] block = AuditableRandom.GetBlockChaCha20(Seed(), string.Empty, FixedTick);
		Assert.Equal(
			"9920948603E3546C71DBA31620B9EF98537EEA384010A65C965346EFCC5084AA" +
			"D96A62B6C55EFE0AA323D42CA687F9605D39506D5C1524550DB920201194E2C7",
			Convert.ToHexString(block));
	}

	[Fact]
	public void SameInputs_ReproduceIdentically()
	{
		byte[] a = AuditableRandom.GetBlockChaCha20(Seed(), "abc", 12345);
		byte[] b = AuditableRandom.GetBlockChaCha20(Seed(), "abc", 12345);
		Assert.Equal(a, b);
	}

	[Fact]
	public void DifferentTick_ProducesDifferentBlock()
	{
		byte[] a = AuditableRandom.GetBlockChaCha20(Seed(), "abc", 1);
		byte[] b = AuditableRandom.GetBlockChaCha20(Seed(), "abc", 2);
		Assert.NotEqual(a, b);
	}

	[Fact]
	public void DifferentUserId_ProducesDifferentBlock()
	{
		byte[] a = AuditableRandom.GetBlockChaCha20(Seed(), "userA", 1);
		byte[] b = AuditableRandom.GetBlockChaCha20(Seed(), "userB", 1);
		Assert.NotEqual(a, b);
	}

	[Fact]
	public void DifferentSeed_ProducesDifferentBlock()
	{
		byte[] other = Seed();
		other[0] ^= 0xFF;
		byte[] a = AuditableRandom.GetBlockChaCha20(Seed(), "abc", 1);
		byte[] b = AuditableRandom.GetBlockChaCha20(other, "abc", 1);
		Assert.NotEqual(a, b);
	}

	[Fact]
	public void EmptyInput_XxHash3_MatchesAuditSpecConstant() =>
		// docs/AUDIT.md 2.1절에 박은 빈 userId 해시 상수와 실제 구현이 일치해야 한다.
		Assert.Equal(0x2D06800538D394C2UL,
			System.IO.Hashing.XxHash3.HashToUInt64(ReadOnlySpan<byte>.Empty));
}

/// <summary>
/// 카이제곱 검정으로 ChaCha20 블록 출력의 균등 분포를 검증한다.
/// GetBlockChaCha20(seed, userId, tick) 오버로드를 사용하므로 Initialize() 없이 독립 실행된다.
/// 각 검정의 임계값은 α=0.001 수준이므로, CSPRNG에서 이 임계값을 초과할 확률은 사실상 0이다.
/// </summary>
public class UniformDistributionTests(ITestOutputHelper output)
{
	private static byte[] Seed()
	{
		byte[] s = new byte[32];
		for (Int32 i = 0; i < 32; i++)
			s[i] = (byte)(0xC0 + i);
		return s;
	}

	// 카이제곱 임계값 (α=0.001): 통계표 기준 — ChaCha20은 사실상 통과 보장
	private const double ChiSq9Df = 27.877;    // 9 자유도 (10-버킷 검정)
	private const double ChiSq255Df = 310.457; // 255 자유도 (256-버킷 바이트 검정)

	// χ²/df ≈ 1.0이 이상적. 1.5 이하: 우수, 2.5 이하: 양호, 초과: 보통
	private static string UniformityGrade(double chiSq, Int32 df) =>
		(chiSq / df) switch { <= 1.5 => "우수", <= 2.5 => "양호", _ => "보통" };

	private void WriteQuality(double chiSq, Int32 df, Int32[] counts, double expected)
	{
		double maxDevPct = counts.Max(c => Math.Abs(c - expected)) / expected * 100.0;
		output.WriteLine(
			$"균등 품질: {UniformityGrade(chiSq, df)}  " +
			$"χ²/df={chiSq / df:F3} (기댓값 1.0)  " +
			$"최대 편차 {maxDevPct:F1}%");
	}

	[Fact]
	public void ByteOutput_ChiSquared_IsUniform()
	{
		// 1000 블록 × 64 바이트 = 64,000 샘플, 256 버킷, 버킷당 기대값 = 250
		const Int32 NumBlocks = 1000;
		const Int32 Buckets = 256;
		double expected = NumBlocks * 64.0 / Buckets;

		Int32[] counts = new Int32[Buckets];
		byte[] seed = Seed();
		for (Int32 i = 0; i < NumBlocks; i++)
		{
			byte[] block = AuditableRandom.GetBlockChaCha20(seed, "byte-dist", (Int64)i + 1);
			foreach (byte b in block)
				counts[b]++;
		}

		double chiSq = counts.Sum(c => Math.Pow(c - expected, 2) / expected);
		output.WriteLine($"샘플: {NumBlocks * 64:N0}  버킷: {Buckets}  기대값/버킷: {expected:F0}");
		output.WriteLine($"χ²={chiSq:F3}  임계값={ChiSq255Df} (255 df, α=0.001)  여유={ChiSq255Df - chiSq:F3}");
		WriteQuality(chiSq, Buckets - 1, counts, expected);
		Assert.True(chiSq < ChiSq255Df,
			$"바이트 균등성 실패: χ²={chiSq:F2} > 임계값 {ChiSq255Df} (255 df, α=0.001)");
	}

	[Fact]
	public void IntegerBuckets_ChiSquared_IsUniform()
	{
		// 10,000 샘플, 10 버킷, 버킷당 기대값 = 1,000
		const Int32 Buckets = 10;
		const Int32 Samples = 10_000;
		double expected = (double)Samples / Buckets;

		Int32[] counts = new Int32[Buckets];
		byte[] seed = Seed();
		for (Int64 tick = 1; tick <= Samples; tick++)
		{
			byte[] block = AuditableRandom.GetBlockChaCha20(seed, string.Empty, tick);
			UInt32 raw = BinaryPrimitives.ReadUInt32BigEndian(block);
			counts[raw % (UInt32)Buckets]++;
		}

		double chiSq = counts.Sum(c => Math.Pow(c - expected, 2) / expected);
		output.WriteLine($"샘플: {Samples:N0}  버킷: {Buckets}  기대값/버킷: {expected:F0}");
		output.WriteLine($"버킷별 카운트: [{string.Join(", ", counts)}]");
		output.WriteLine($"χ²={chiSq:F3}  임계값={ChiSq9Df} (9 df, α=0.001)  여유={ChiSq9Df - chiSq:F3}");
		WriteQuality(chiSq, Buckets - 1, counts, expected);
		Assert.True(chiSq < ChiSq9Df,
			$"정수 버킷 균등성 실패: χ²={chiSq:F2} > 임계값 {ChiSq9Df} (9 df, α=0.001)");
	}

	[Fact]
	public void DoubleOutput_ChiSquared_IsUniform()
	{
		// NextDouble과 동일한 추출 로직(big-endian uint64 >> 11, ×2⁻⁵³)으로 분포 검정
		const Int32 Buckets = 10;
		const Int32 Samples = 10_000;
		double expected = (double)Samples / Buckets;

		Int32[] counts = new Int32[Buckets];
		byte[] seed = Seed();
		for (Int64 tick = 1; tick <= Samples; tick++)
		{
			byte[] block = AuditableRandom.GetBlockChaCha20(seed, "dbl-dist", tick);
			UInt64 raw = BinaryPrimitives.ReadUInt64BigEndian(block);
			double value = (raw >> 11) * (1.0 / (1UL << 53)); // [0, 1)
			counts[(Int32)(value * Buckets)]++;
		}

		double chiSq = counts.Sum(c => Math.Pow(c - expected, 2) / expected);
		output.WriteLine($"샘플: {Samples:N0}  버킷: {Buckets}  기대값/버킷: {expected:F0}");
		output.WriteLine($"버킷별 카운트: [{string.Join(", ", counts)}]");
		output.WriteLine($"χ²={chiSq:F3}  임계값={ChiSq9Df} (9 df, α=0.001)  여유={ChiSq9Df - chiSq:F3}");
		WriteQuality(chiSq, Buckets - 1, counts, expected);
		Assert.True(chiSq < ChiSq9Df,
			$"double 버킷 균등성 실패: χ²={chiSq:F2} > 임계값 {ChiSq9Df} (9 df, α=0.001)");
	}

	[Fact]
	public void LemireDerivation_ChiSquared_IsUniform()
	{
		// NextUInt32와 동일한 Lemire 유도(내부 TryReduce)를 keystream에 적용해
		// 유도식 자체가 편향을 만들지 않는지 검정한다(기존 검정들은 % 버킷을 직접 적용).
		const Int32 Buckets = 10;
		const Int32 Samples = 10_000;
		double expected = (double)Samples / Buckets;

		Int32[] counts = new Int32[Buckets];
		byte[] seed = Seed();
		Span<byte> block = stackalloc byte[64];
		for (Int64 tick = 1; tick <= Samples; tick++)
		{
			AuditableRandom.GetBlockChaCha20(seed, "lemire-dist", tick, block);
			for (Int32 i = 0; i <= 64 - 4; i += 4)
			{
				UInt32 raw = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(i, 4));
				if (AuditableRandom.TryReduce(raw, (UInt32)Buckets, out UInt32 value))
				{
					counts[value]++;
					break;
				}
			}
		}

		double chiSq = counts.Sum(c => Math.Pow(c - expected, 2) / expected);
		output.WriteLine($"샘플: {Samples:N0}  버킷: {Buckets}  기대값/버킷: {expected:F0}");
		output.WriteLine($"버킷별 카운트: [{string.Join(", ", counts)}]");
		output.WriteLine($"χ²={chiSq:F3}  임계값={ChiSq9Df} (9 df, α=0.001)  여유={ChiSq9Df - chiSq:F3}");
		WriteQuality(chiSq, Buckets - 1, counts, expected);
		Assert.True(chiSq < ChiSq9Df,
			$"Lemire 유도 균등성 실패: χ²={chiSq:F2} > 임계값 {ChiSq9Df} (9 df, α=0.001)");
	}

	[Fact]
	public void SameUser_LargeTickGaps_ChiSquared_IsUniform()
	{
		// 동일 유저가 1분~1시간 간격으로 요청할 때의 균등성 검증.
		// tick이 드문드문 퍼져 있어도 nonce 고유성이 유지되므로 분포가 균등해야 한다.
		const Int32 Buckets = 10;
		const Int32 Samples = 10_000;
		// DateTime.Ticks 단위: 1틱 = 100ns
		const Int64 MinGap = 60L * 10_000_000;       // 1분
		const Int64 MaxGap = 3_600L * 10_000_000;    // 1시간
		const string UserId = "user-large-gap-test";
		double expected = (double)Samples / Buckets;

		// 간격 생성용 별도 시드 — 콘텐츠 시드(0xC0..)와 독립
		byte[] gapSeed = new byte[32];
		for (Int32 i = 0; i < 32; i++) gapSeed[i] = (byte)(0xD0 + i);

		Int32[] counts = new Int32[Buckets];
		byte[] seed = Seed();
		// 현실적인 기준 시각: 2025-01-01 UTC
		Int64 tick = new DateTime(2025, 1, 1, 0, 0, 0, DateTimeKind.Utc).Ticks;

		for (Int32 i = 0; i < Samples; i++)
		{
			byte[] block = AuditableRandom.GetBlockChaCha20(seed, UserId, tick);
			UInt32 raw = BinaryPrimitives.ReadUInt32BigEndian(block);
			counts[raw % (UInt32)Buckets]++;

			// 다음 요청까지의 간격을 결정론적으로 생성 [MinGap, MaxGap)
			byte[] gapBlock = AuditableRandom.GetBlockChaCha20(gapSeed, string.Empty, (Int64)i + 1);
			UInt64 gapRaw = BinaryPrimitives.ReadUInt64BigEndian(gapBlock);
			tick += MinGap + (Int64)(gapRaw % (UInt64)(MaxGap - MinGap));
		}

		double chiSq = counts.Sum(c => Math.Pow(c - expected, 2) / expected);
		output.WriteLine($"샘플: {Samples:N0}  버킷: {Buckets}  기대값/버킷: {expected:F0}");
		output.WriteLine($"tick 간격: {MinGap / 10_000_000 / 60}분 ~ {MaxGap / 10_000_000 / 60}분");
		output.WriteLine($"버킷별 카운트: [{string.Join(", ", counts)}]");
		output.WriteLine($"χ²={chiSq:F3}  임계값={ChiSq9Df} (9 df, α=0.001)  여유={ChiSq9Df - chiSq:F3}");
		WriteQuality(chiSq, Buckets - 1, counts, expected);
		Assert.True(chiSq < ChiSq9Df,
			$"대형 간격 균등성 실패: χ²={chiSq:F2} > 임계값 {ChiSq9Df} (9 df, α=0.001)");
	}
}

/// <summary>
/// 당첨 확률 1%인 추첨을 10명의 사용자에 대해 반복 실행하며,
/// 각 사용자의 "연속 미당첨(streak)" 길이를 수집한다. 최장 기록 하나만이 아니라
/// 상위 3개(TOP 3) 연속 미당첨 streak을 사용자별로 모아 표시한다.
/// 명시 seed 경로(GetBlockChaCha20(seed, userId, tick))를 쓰므로
/// Initialize() 없이 독립적이고 재현 가능하게 실행된다.
/// </summary>
public class NoWinStreakTests(ITestOutputHelper output)
{
	private static byte[] Seed()
	{
		byte[] s = new byte[32];
		for (Int32 i = 0; i < 32; i++)
			s[i] = (byte)(0xE0 + i);
		return s;
	}

	[Fact]
	public void AuditableRandom_Top3NoWinStreaks_PerUser_100Draws() => RunTop3NoWinStreaks(100);

	[Fact]
	public void AuditableRandom_Top3NoWinStreaks_PerUser_200Draws() => RunTop3NoWinStreaks(200);

	[Fact]
	public void AuditableRandom_Top3NoWinStreaks_PerUser_300Draws() => RunTop3NoWinStreaks(300);

	[Fact]
	public void AuditableRandom_Top3NoWinStreaks_PerUser_400Draws() => RunTop3NoWinStreaks(400);

	[Fact]
	public void AuditableRandom_Top3NoWinStreaks_PerUser_500Draws() => RunTop3NoWinStreaks(500);

	[Fact]
	public void AuditableRandom_Top3NoWinStreaks_PerUser_100000Draws() => RunTop3NoWinStreaks(100_000);

	[Fact]
	public void SystemRandom_Top3NoWinStreaks_PerUser_100Draws() => RunTop3NoWinStreaksWithSystemRandom(100);

	[Fact]
	public void SystemRandom_Top3NoWinStreaks_PerUser_200Draws() => RunTop3NoWinStreaksWithSystemRandom(200);

	[Fact]
	public void SystemRandom_Top3NoWinStreaks_PerUser_300Draws() => RunTop3NoWinStreaksWithSystemRandom(300);

	[Fact]
	public void SystemRandom_Top3NoWinStreaks_PerUser_400Draws() => RunTop3NoWinStreaksWithSystemRandom(400);

	[Fact]
	public void SystemRandom_Top3NoWinStreaks_PerUser_500Draws() => RunTop3NoWinStreaksWithSystemRandom(500);

	[Fact]
	public void SystemRandom_Top3NoWinStreaks_PerUser_100000Draws() => RunTop3NoWinStreaksWithSystemRandom(100_000);

	/// <summary>
	/// 추첨 횟수가 적은(수백 회) 시나리오의 공통 본문. 당첨이 평균 수 회뿐이라
	/// 완료된 streak이 3개 미만일 수 있으므로 >=3은 단언하지 않는다.
	/// </summary>
	private void RunTop3NoWinStreaks(Int32 drawsPerUser)
	{
		const Int32 UserCount = 10;
		const Int32 WinNumerator = 1;     // 당첨 확률 1% = Hits(userId, 1, 100)
		const Int32 WinDenominator = 100;

		byte[] seed = Seed();

		output.WriteLine(
			$"사용자: {UserCount}명  추첨: {drawsPerUser:N0}회  " +
			$"당첨 확률: {100.0 * WinNumerator / WinDenominator:F0}% (Hits(userId, {WinNumerator}, {WinDenominator}))");
		output.WriteLine(new string('-', 64));

		for (Int32 u = 0; u < UserCount; u++)
		{
			string userId = $"user-{u:D2}";

			// 상위 3개 streak만 내림차순으로 유지한다(네 번째로 작은 값은 버린다).
			Int32[] top3 = [0, 0, 0];
			Int32 currentStreak = 0;
			Int32 wins = 0;
			Int64 totalMisses = 0;

			for (Int64 tick = 1; tick <= drawsPerUser; tick++)
			{
				// Hits(userId, WinNumerator, WinDenominator)와 동일한 명중 판정을 명시 seed로 결정론적으로 수행한다.
				if (HitsValue(seed, userId, tick, WinNumerator, WinDenominator)) // 당첨 → 진행 중이던 미당첨 streak 종료
				{
					wins++;
					RecordStreak(top3, currentStreak);
					currentStreak = 0;
				}
				else // 미당첨 → streak 증가
				{
					currentStreak++;
					totalMisses++;
				}
			}
			// 마지막까지 당첨 없이 끝난 잔여 streak도 후보로 기록한다.
			RecordStreak(top3, currentStreak);

			// 불변식: 모든 추첨은 당첨 또는 미당첨 중 정확히 하나다(seed 무관, 항상 성립).
			Assert.Equal(drawsPerUser, wins + totalMisses);
			// TOP 3는 내림차순이어야 한다.
			Assert.True(top3[0] >= top3[1] && top3[1] >= top3[2],
				$"{userId}: TOP3가 내림차순이 아님 [{top3[0]}, {top3[1]}, {top3[2]}]");
			// 추첨이 적어 완료 streak이 3개 미만일 수 있으므로 >=3은 단언하지 않는다.
			// 대신 최장 streak이 총 추첨 수를 넘지 않는지(당첨 0회면 drawsPerUser까지 가능)만 검증한다.
			Assert.InRange(top3[0], 0, drawsPerUser);

			output.WriteLine(
				$"{userId}  당첨 {wins,3}회  " +
				$"TOP3 연속 미당첨: [{top3[0],3}, {top3[1],3}, {top3[2],3}]");
		}
	}

	/// <summary>
	/// 위와 동일한 시나리오를 .NET 기본 랜덤 엔진(<see cref="Random"/>)으로 실행해 비교 기준선을 제공한다.
	/// AuditableRandom의 ChaCha20 기반 결과가 평범한 PRNG와 통계적으로 다르지 않음을 보여주는 것이 목적이다.
	/// 사용자별 고정 시드(SystemRandomSeedBase + u)로 결정론적·재현 가능하게 동작한다.
	/// </summary>
	private void RunTop3NoWinStreaksWithSystemRandom(Int32 drawsPerUser)
	{
		const Int32 UserCount = 10;
		const Int32 WinDenominator = 100; // 당첨 확률 1% (Next(WinDenominator) == 0)
		const Int32 SystemRandomSeedBase = 20260608;

		output.WriteLine(
			$"[System.Random] 사용자: {UserCount}명  추첨: {drawsPerUser:N0}회  " +
			$"당첨 확률: {100.0 / WinDenominator:F0}% (Next({WinDenominator}) == 0)");
		output.WriteLine(new string('-', 64));

		for (Int32 u = 0; u < UserCount; u++)
		{
			string userId = $"user-{u:D2}";
			Random random = new(SystemRandomSeedBase + u);

			Int32[] top3 = [0, 0, 0];
			Int32 currentStreak = 0;
			Int32 wins = 0;
			Int64 totalMisses = 0;

			for (Int64 tick = 1; tick <= drawsPerUser; tick++)
			{
				Int32 draw = random.Next(WinDenominator);

				if (draw == 0) // 당첨 → 진행 중이던 미당첨 streak 종료
				{
					wins++;
					RecordStreak(top3, currentStreak);
					currentStreak = 0;
				}
				else // 미당첨 → streak 증가
				{
					currentStreak++;
					totalMisses++;
				}
			}
			// 마지막까지 당첨 없이 끝난 잔여 streak도 후보로 기록한다.
			RecordStreak(top3, currentStreak);

			Assert.Equal(drawsPerUser, wins + totalMisses);
			Assert.True(top3[0] >= top3[1] && top3[1] >= top3[2],
				$"{userId}: TOP3가 내림차순이 아님 [{top3[0]}, {top3[1]}, {top3[2]}]");
			Assert.InRange(top3[0], 0, drawsPerUser);

			output.WriteLine(
				$"{userId}  당첨 {wins,3}회  " +
				$"TOP3 연속 미당첨: [{top3[0],3}, {top3[1],3}, {top3[2],3}]");
		}
	}

	/// <summary>
	/// 명시 seed 경로로 <c>NextInt32(userId, maxExclusive)</c>와 동일한 <c>[0, maxExclusive)</c> 값을 뽑는다.
	/// 전역 <see cref="AuditableRandom.NextUInt32(string, UInt32, out Int64)"/>와 똑같은
	/// Lemire multiply-shift 거부표본추출(모듈로 편향 없음)을 한 블록의 16워드에 적용한다.
	/// Initialize() 없이 결정론적·재현 가능하게 실행되도록 seed와 tick을 직접 받는다.
	/// </summary>
	private static UInt32 NextValue(byte[] seed, string userId, Int64 tick, UInt32 maxExclusive)
	{
		Span<byte> block = stackalloc byte[64];
		while (true)
		{
			AuditableRandom.GetBlockChaCha20(seed, userId, tick, block);
			for (Int32 i = 0; i <= 64 - 4; i += 4)
			{
				UInt32 raw = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(i, 4));
				UInt64 product = (UInt64)raw * maxExclusive;
				UInt32 low = (UInt32)product;
				if (low >= maxExclusive || low >= unchecked(0u - maxExclusive) % maxExclusive)
					return (UInt32)(product >> 32);
			}
			// 한 블록의 16워드가 모두 거부될 확률은 사실상 0이지만, 전역 NextUInt32와 동형으로
			// 다음 tick에서 결정론적으로 재시도한다(새 tick을 발급받는 대신 tick+1로 진행).
			tick++;
		}
	}

	/// <summary>
	/// 명시 seed 경로로 전역 <see cref="AuditableRandom.Hits(string, Int32, Int32, out Int64)"/>와 동일하게
	/// 명중(당첨) 여부를 판정한다. 전역 Hits가 <c>NextInt32(denominator) &lt; numerator</c>인 것과 동형으로,
	/// 여기서는 <see cref="NextValue"/>(= 명시 seed 경로의 Next)에 같은 비교를 적용한다.
	/// </summary>
	private static bool HitsValue(byte[] seed, string userId, Int64 tick, Int32 numerator, Int32 denominator) =>
		NextValue(seed, userId, tick, (UInt32)denominator) < numerator;

	/// <summary>streak을 상위 3개 배열(내림차순)에 삽입한다. 최솟값 이하면 버린다.</summary>
	private static void RecordStreak(Int32[] top3, Int32 streak)
	{
		if (streak <= top3[2])
			return;

		if (streak >= top3[0])
		{
			top3[2] = top3[1];
			top3[1] = top3[0];
			top3[0] = streak;
		}
		else if (streak >= top3[1])
		{
			top3[2] = top3[1];
			top3[1] = streak;
		}
		else
		{
			top3[2] = streak;
		}
	}
}

/// <summary>
/// 전역 Initialize는 프로세스당 단 한 번만 성공하는 정적 상태라,
/// 이 어셈블리에서 Initialize를 호출하는 테스트는 이 하나뿐이어야 한다.
/// A3(재시작 간 tick 유일성)와 이중 초기화 방지를 함께 검증한다.
/// </summary>
public class InitializeTests
{
	[Fact]
	public void Initialize_FloorsTickAboveResume_AndRejectsSecondCall()
	{
		byte[] seed = new byte[32];
		RandomNumberGenerator.Fill(seed);

		// 현재 시각에 해당하는 tick보다 확실히 큰 값을 줘서 floor 로직을 실제로 검증한다.
		Int64 resume = DateTime.UtcNow.Ticks + TimeSpan.FromDays(3650).Ticks;
		Assert.False(AuditableRandom.IsInitialized); // Initialize 전에는 false
		AuditableRandom.Initialize(seed, resume);
		Assert.True(AuditableRandom.IsInitialized);  // Initialize 후에는 true

		// 이후 발급되는 tick은 resumeAfterTick을 반드시 초과해야 한다.
		AuditableRandom.NextInt32("u", 1000, out Int64 tick);
		Assert.True(tick > resume, $"발급 tick({tick})이 resume({resume})을 초과해야 한다");

		// B2: 전역 캐시 키 경로(GetBlockChaCha20(userId, tick))의 출력이
		// 동일 시드의 명시 시드 경로와 바이트 단위로 일치해야 한다.
		byte[] viaCachedKey = AuditableRandom.GetBlockChaCha20("cmp-user", 777L);
		byte[] viaExplicitSeed = AuditableRandom.GetBlockChaCha20(seed, "cmp-user", 777L);
		Assert.Equal(viaExplicitSeed, viaCachedKey);

		// Shuffle은 인덱스 경계 버그가 없어야 한다(유효 순열 보존: 원소 손실/중복/범위 이탈 없음).
		List<Int32> items = Enumerable.Range(0, 200).ToList();
		AuditableRandom.Shuffle(items);
		Assert.Equal(Enumerable.Range(0, 200), items.OrderBy(x => x));

		// Span/배열 오버로드도 유효 순열을 보존해야 한다.
		Int32[] arr = Enumerable.Range(0, 300).ToArray();
		AuditableRandom.Shuffle(arr); // 배열 오버로드
		Assert.Equal(Enumerable.Range(0, 300), arr.OrderBy(x => x));

		Span<Int32> span = Enumerable.Range(0, 250).ToArray();
		AuditableRandom.Shuffle(span); // Span 오버로드
		Int32[] spanResult = span.ToArray();
		Assert.Equal(Enumerable.Range(0, 250), spanResult.OrderBy(x => x));

		// userId 바인딩 셔플 오버로드도 유효 순열을 보존해야 한다.
		List<Int32> userItems = Enumerable.Range(0, 150).ToList();
		AuditableRandom.Shuffle("shuffle-user", userItems);
		Assert.Equal(Enumerable.Range(0, 150), userItems.OrderBy(x => x));

		// A3 보강: Shuffle도 tick을 반환해야 resumeAfterTick 계약(발급 tick의 최댓값 기록)을 지킬 수 있다.
		// 셔플 전체가 tick 하나에서 유도되므로, 그 tick 하나만으로 순열이 재현되어야 한다.
		// (여러 tick을 소비하던 이전 구현이라면 이 재현이 성립할 수 없다.)
		List<Int32> shuffled = Enumerable.Range(0, 500).ToList();
		AuditableRandom.Shuffle("audit-shuffle", shuffled, out Int64 shuffleTick);
		Assert.True(shuffleTick > resume, $"셔플 tick({shuffleTick})이 resume({resume})을 초과해야 한다");
		Assert.Equal(Enumerable.Range(0, 500), shuffled.OrderBy(x => x));

		List<Int32> replayGlobal = Enumerable.Range(0, 500).ToList();
		AuditableRandom.Shuffle("audit-shuffle", shuffleTick, replayGlobal);
		Assert.Equal(shuffled, replayGlobal);

		// 명시 seed 재현 경로도 전역 키 경로와 같은 순열을 내야 한다.
		List<Int32> replaySeed = Enumerable.Range(0, 500).ToList();
		AuditableRandom.Shuffle(seed, "audit-shuffle", shuffleTick, replaySeed);
		Assert.Equal(shuffled, replaySeed);

		// 스왑이 없으면 tick을 발급하지 않는다(0). 발급된 tick은 항상 양수이므로 구분된다.
		AuditableRandom.Shuffle("audit-shuffle", new Int32[1], out Int64 emptyTick);
		Assert.Equal(0L, emptyTick);

		// 읽기 전용 IList는 tick을 발급하기 전에 NotSupportedException으로 실패해야 한다.
		// resume이 10년 뒤라 시각 기준값이 슬롯 카운터를 따라잡지 못하므로, 같은 스레드(같은 슬롯)의 다음 tick은
		// 정확히 직전 tick + 64다. 사이에 실패한 셔플이 tick을 소비했다면 +128 이상이 된다.
		AuditableRandom.NextUInt32("ro-probe", out Int64 beforeReadOnly);
		IList<Int32> readOnly = Enumerable.Range(0, 10).ToList().AsReadOnly();
		Assert.Throws<NotSupportedException>(() => AuditableRandom.Shuffle("ro-probe", readOnly, out _));
		Assert.Equal(Enumerable.Range(0, 10), readOnly); // 내용도 그대로다.
		AuditableRandom.NextUInt32("ro-probe", out Int64 afterReadOnly);
		Assert.Equal(beforeReadOnly + 64, afterReadOnly);

		// 배열·ArraySegment는 IList.IsReadOnly가 true지만 쓰기는 되므로 거부되지 않아야 한다.
		IList<Int32> segment = new ArraySegment<Int32>(Enumerable.Range(0, 100).ToArray());
		AuditableRandom.Shuffle("ro-probe", segment, out _);
		Assert.Equal(Enumerable.Range(0, 100), segment.OrderBy(x => x));
		IList<object> covariant = Enumerable.Range(0, 100).Select(i => i.ToString()).ToArray();
		AuditableRandom.Shuffle("ro-probe", covariant, out _);
		Assert.Equal(100, covariant.Distinct().Count());

		// Fill 라운드트립: 전역 경로로 생성한 임의 길이 keystream을
		// (seed, userId, tick)만으로 동일하게 재현한다(멀티블록 + 64바이트 미만 꼬리 포함).
		byte[] fillOut = new byte[150];
		AuditableRandom.Fill("fill-user", fillOut, out Int64 fillTick);
		Assert.True(fillTick > resume);
		byte[] fillRepro = new byte[150];
		AuditableRandom.Fill(seed, "fill-user", fillTick, fillRepro);
		Assert.Equal(fillRepro, fillOut);
		// 전역 키 재현 오버로드도 명시 seed 경로와 일치해야 한다.
		byte[] fillReproGlobal = new byte[150];
		AuditableRandom.Fill("fill-user", fillTick, fillReproGlobal);
		Assert.Equal(fillRepro, fillReproGlobal);

		// 부호 없는 범위 오버로드: 결과가 [min, max) 안에 있고 tick은 resume를 초과해야 한다.
		for (Int32 k = 0; k < 100; k++)
		{
			UInt32 u = AuditableRandom.NextUInt32("u", 1000u, 2000u, out Int64 uTick);
			Assert.InRange(u, 1000u, 1999u);
			Assert.True(uTick > resume);

			UInt64 ul = AuditableRandom.NextUInt64(500_000_000_000UL, 500_000_000_100UL);
			Assert.InRange(ul, 500_000_000_000UL, 500_000_000_099UL);
		}

		// 전 범위 오버로드: 거부 없이 블록 앞 4/8바이트를 그대로 쓰므로 저장된 tick만으로 직접 재현된다.
		UInt32 u32Full = AuditableRandom.NextUInt32("full-user", out Int64 u32Tick);
		Assert.True(u32Tick > resume);
		byte[] u32Block = AuditableRandom.GetBlockChaCha20(seed, "full-user", u32Tick);
		Assert.Equal(BinaryPrimitives.ReadUInt32BigEndian(u32Block), u32Full);

		UInt64 u64Full = AuditableRandom.NextUInt64("full-user", out Int64 u64Tick);
		Assert.True(u64Tick > resume);
		byte[] u64Block = AuditableRandom.GetBlockChaCha20(seed, "full-user", u64Tick);
		Assert.Equal(BinaryPrimitives.ReadUInt64BigEndian(u64Block), u64Full);

		// 부동소수 유도식(AUDIT.md §3.2)을 고정한다. 거부 없이 블록 앞 4/8바이트를 쓰므로
		// 저장된 tick만으로 비트 단위 재현이 가능해야 한다. 향후 최적화가 계약을 조용히
		// 바꾸면(예: 시프트 폭 변경) 여기서 잡힌다.
		float single = AuditableRandom.NextSingle("float-user", out Int64 singleTick);
		Assert.True(singleTick > resume);
		byte[] singleBlock = AuditableRandom.GetBlockChaCha20(seed, "float-user", singleTick);
		UInt32 singleRaw = BinaryPrimitives.ReadUInt32BigEndian(singleBlock);
		Assert.Equal((singleRaw >> 8) * (1.0f / (1U << 24)), single);

		double dbl = AuditableRandom.NextDouble("float-user", out Int64 dblTick);
		byte[] dblBlock = AuditableRandom.GetBlockChaCha20(seed, "float-user", dblTick);
		UInt64 dblRaw = BinaryPrimitives.ReadUInt64BigEndian(dblBlock);
		Assert.Equal((dblRaw >> 11) * (1.0 / (1UL << 53)), dbl);

		// 무인자 오버로드(빈 userId)도 같은 계약을 따른다.
		UInt64 u64Empty = AuditableRandom.NextUInt64(out Int64 u64EmptyTick);
		byte[] u64EmptyBlock = AuditableRandom.GetBlockChaCha20(seed, string.Empty, u64EmptyTick);
		Assert.Equal(BinaryPrimitives.ReadUInt64BigEndian(u64EmptyBlock), u64Empty);

		// 부호 있는 전 범위 오버로드: 전 범위 부호 없는 추출의 비트 패턴을 2의 보수로 재해석한다.
		Int32 i32Full = AuditableRandom.NextInt32("full-user", out Int64 i32Tick);
		Assert.True(i32Tick > resume);
		byte[] i32Block = AuditableRandom.GetBlockChaCha20(seed, "full-user", i32Tick);
		Assert.Equal(unchecked((Int32)BinaryPrimitives.ReadUInt32BigEndian(i32Block)), i32Full);

		Int64 i64Full = AuditableRandom.NextInt64("full-user", out Int64 i64Tick);
		Assert.True(i64Tick > resume);
		byte[] i64Block = AuditableRandom.GetBlockChaCha20(seed, "full-user", i64Tick);
		Assert.Equal(unchecked((Int64)BinaryPrimitives.ReadUInt64BigEndian(i64Block)), i64Full);

		// 감사 라운드트립: NextInt32/NextDouble로 뽑은 값을 (seed, userId, tick)만으로 동일하게 재현한다.
		// 저장된 seed로 재현하는 실제 감사 경로(전역 상태와 무관)를 검증한다 — 이 라이브러리의 핵심 계약.
		for (Int32 k = 0; k < 50; k++)
		{
			const UInt32 Max = 1000;
			Int32 drawn = AuditableRandom.NextInt32("audit-user", (Int32)Max, out Int64 drawTick);

			// 재현: 저장한 seed로 동일 블록을 만들고 생성 당시와 동일한 Lemire 거부표본 스캔을 적용.
			byte[] block = AuditableRandom.GetBlockChaCha20(seed, "audit-user", drawTick);
			Int32 reproduced = -1;
			for (Int32 i = 0; i <= 64 - 4; i += 4)
			{
				UInt32 raw = BinaryPrimitives.ReadUInt32BigEndian(block.AsSpan(i, 4));
				UInt64 product = (UInt64)raw * Max;
				UInt32 low = (UInt32)product;
				if (low >= Max || low >= unchecked(0u - Max) % Max)
				{
					reproduced = (Int32)(product >> 32);
					break;
				}
			}
			Assert.Equal(drawn, reproduced);

			// NextDouble은 거부 없이 앞 8바이트만 쓰므로 직접 재현된다.
			double dDrawn = AuditableRandom.NextDouble("audit-user", out Int64 dTick);
			byte[] dBlock = AuditableRandom.GetBlockChaCha20(seed, "audit-user", dTick);
			UInt64 dRaw = BinaryPrimitives.ReadUInt64BigEndian(dBlock);
			double dRepro = (dRaw >> 11) * (1.0 / (1UL << 53));
			Assert.Equal(dDrawn, dRepro);
		}

		// Hits 헬퍼: 확률 numerator/denominator로 명중하며, 명중 여부까지 (seed, userId, tick)만으로 재현된다.
		// Hits는 내부적으로 NextInt32(denominator) < numerator이므로, 저장된 tick의 Lemire 스캔 결과로 명중을 재현한다.
		{
			const Int32 Numerator = 3000;     // 30.00%
			const UInt32 Denominator = 10000;
			const Int32 Trials = 20_000;
			Int32 hitCount = 0;
			for (Int32 k = 0; k < Trials; k++)
			{
				bool hit = AuditableRandom.Hits("hit-user", Numerator, (Int32)Denominator, out Int64 hitTick);
				Assert.True(hitTick > resume);
				if (hit)
					hitCount++;

				// 재현: 저장한 seed로 동일 블록을 만들고 Next와 동일한 Lemire 스캔 후 < numerator로 판정.
				byte[] block = AuditableRandom.GetBlockChaCha20(seed, "hit-user", hitTick);
				Int32 reproduced = -1;
				for (Int32 i = 0; i <= 64 - 4; i += 4)
				{
					UInt32 raw = BinaryPrimitives.ReadUInt32BigEndian(block.AsSpan(i, 4));
					UInt64 product = (UInt64)raw * Denominator;
					UInt32 low = (UInt32)product;
					if (low >= Denominator || low >= unchecked(0u - Denominator) % Denominator)
					{
						reproduced = (Int32)(product >> 32);
						break;
					}
				}
				Assert.Equal(hit, reproduced < Numerator);
			}

			// 30% 비율로 수렴해야 한다(20k 시행, p=0.3의 ±0.02는 약 6σ로 매우 안전).
			double rate = (double)hitCount / Trials;
			Assert.InRange(rate, 0.28, 0.32);
		}

		// Hits 경계: numerator==0은 절대 명중하지 않고, numerator==denominator는 항상 명중한다.
		// 두 경계 모두 결정론적이지만 tick은 발급되어 감사 기록이 균일하게 남는다.
		for (Int32 k = 0; k < 100; k++)
		{
			Assert.False(AuditableRandom.Hits("hit-bound", 0, 10000, out Int64 neverTick));
			Assert.True(neverTick > resume);
			Assert.True(AuditableRandom.Hits("hit-bound", 10000, 10000, out Int64 alwaysTick));
			Assert.True(alwaysTick > resume);
		}

		// Hits(double): 확률 probability로 명중하며, NextDouble과 동일하게 앞 8바이트만 쓰므로
		// 명중 여부가 (seed, userId, tick)만으로 거부 없이 직접 재현된다.
		{
			const double Probability = 0.3;
			const Int32 Trials = 20_000;
			Int32 hitCount = 0;
			for (Int32 k = 0; k < Trials; k++)
			{
				bool hit = AuditableRandom.Hits("hit-dbl", Probability, out Int64 hitTick);
				Assert.True(hitTick > resume);
				if (hit)
					hitCount++;

				// 재현: 저장한 seed로 동일 블록의 앞 8바이트를 NextDouble과 동일하게 추출 후 < probability로 판정.
				byte[] block = AuditableRandom.GetBlockChaCha20(seed, "hit-dbl", hitTick);
				UInt64 raw = BinaryPrimitives.ReadUInt64BigEndian(block);
				double value = (raw >> 11) * (1.0 / (1UL << 53));
				Assert.Equal(hit, value < Probability);
			}

			double rate = (double)hitCount / Trials;
			Assert.InRange(rate, 0.28, 0.32);
		}

		// Hits(double) 경계: 0.0은 절대, 1.0은 항상 명중. 두 경계도 tick은 발급된다.
		for (Int32 k = 0; k < 100; k++)
		{
			Assert.False(AuditableRandom.Hits("hit-dbl-bound", 0.0, out Int64 neverTick));
			Assert.True(neverTick > resume);
			Assert.True(AuditableRandom.Hits("hit-dbl-bound", 1.0, out Int64 alwaysTick));
			Assert.True(alwaysTick > resume);
		}

		// -0.0은 0.0과 같은 값이므로 거부하지 않고 0% 확률로 동작해야 한다.
		Assert.False(AuditableRandom.Hits("hit-dbl-bound", -0.0, out Int64 negZeroTick));
		Assert.True(negZeroTick > resume);

		VerifyEveryValueOverloadReplays(seed);
		VerifyOverloadsWithoutTickStayInRange();
		VerifyFullyRejectedBlockRetriesWithNewTick(seed);

		// 동시 발급 tick의 유일성. tick은 nonce 상위 8바이트라 두 추출이 같은 tick을 받으면
		// 같은 (seed, nonce)로 keystream이 재사용된다 — 이 라이브러리에서 가장 무거운 계약이다.
		// GetUniqueExecutionTicks를 손댈 때 조용히 깨질 수 있는 지점이라 명시적으로 고정한다.
		//
		// 웨이브를 나눠 도는 이유: tick 발급은 64개 슬롯의 카운터로 분할되어 있고 슬롯은 스레드 ID로
		// 고른다. 앞 웨이브의 스레드가 죽은 뒤 뒤 웨이브의 스레드가 같은 슬롯을 물려받는데,
		// 카운터가 슬롯이 아니라 스레드에 매여 있으면 물려받은 스레드가 0에서 다시 세면서
		// 앞 웨이브가 이미 발급한 tick을 다시 내놓는다. 웨이브 하나만 돌려서는 그 버그를 볼 수 없다.
		// 스레드를 슬롯 수보다 많이 만들어(96 > 64) 비둘기집 원리로 슬롯 재사용을 보장하고,
		// 실제로 재사용이 일어났는지도 확인한다.
		{
			const Int32 Waves = 12;
			const Int32 Threads = 8;
			const Int32 DrawsPerThread = 1_000;
			const Int32 SlotCount = 64;   // AuditableRandom의 슬롯 수와 같아야 이 테스트가 의미를 가진다.
			HashSet<Int64> seen = new(Waves * Threads * DrawsPerThread);
			HashSet<Int32> usedSlots = new(SlotCount);
			Int32 reusedSlots = 0;

			for (Int32 wave = 0; wave < Waves; wave++)
			{
				Int64[][] perThread = new Int64[Threads][];
				Int32[] slots = new Int32[Threads];
				Thread[] workers = new Thread[Threads];
				for (Int32 t = 0; t < Threads; t++)
				{
					Int32 index = t;
					perThread[index] = new Int64[DrawsPerThread];
					workers[index] = new Thread(() =>
					{
						slots[index] = Environment.CurrentManagedThreadId & (SlotCount - 1);
						for (Int32 k = 0; k < DrawsPerThread; k++)
							AuditableRandom.NextInt32("concurrent-user", 1000, out perThread[index][k]);
					});
				}
				foreach (Thread w in workers)
					w.Start();
				foreach (Thread w in workers)
					w.Join();

				foreach (Int32 slot in slots)
				{
					if (!usedSlots.Add(slot))
						reusedSlots++;
				}

				foreach (Int64[] ticks in perThread)
				{
					// 한 스레드 안에서는 발급 순서대로 증가해야 한다(스레드 간에는 보장하지 않는다).
					for (Int32 k = 1; k < ticks.Length; k++)
						Assert.True(ticks[k] > ticks[k - 1], $"같은 스레드의 tick이 증가하지 않는다: {ticks[k - 1]} → {ticks[k]}");

					foreach (Int64 issued in ticks)
					{
						Assert.True(issued > resume);
						Assert.True(seen.Add(issued), $"tick {issued}이 중복 발급되었다 — nonce 재사용");
					}
				}
			}

			// 슬롯 재사용이 실제로 일어나지 않았다면 이 테스트는 의도한 버그를 볼 수 없는 상태다.
			Assert.True(reusedSlots > 0, $"슬롯 재사용이 한 번도 일어나지 않았다 — 스레드 {Waves * Threads}개, 슬롯 {SlotCount}개");
		}

		// null userId는 ArgumentNullException(초기화 후 전역 경로의 WriteUserIdHash에서 검증).
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.NextInt32(null!, 10));

		// 두 번째 Initialize는 예외.
		Assert.Throws<InvalidOperationException>(() => AuditableRandom.Initialize(seed));
	}

	// 아래 도우미는 전역 초기화가 필요해 독립 테스트로 둘 수 없다. 위 테스트가 초기화를 마친 뒤 호출한다.

	/// <summary>tick을 돌려주는 모든 값 오버로드의 결과가 AuditReplay로 그대로 재현되어야 한다.</summary>
	private static void VerifyEveryValueOverloadReplays(byte[] seed)
	{
		const string U = "replay-user";
		const string E = "";   // userId를 생략한 오버로드는 빈 사용자다.
		for (Int32 k = 0; k < 200; k++)
		{
			Int64 t;
			Assert.Equal(AuditableRandom.NextInt32(U, out t), AuditReplay.NextInt32(seed, U, t));
			Assert.Equal(AuditableRandom.NextInt32(U, 7, out t), AuditReplay.NextInt32(seed, U, t, 7));
			Assert.Equal(AuditableRandom.NextInt32(U, Int32.MinValue, 5, out t), AuditReplay.NextInt32(seed, U, t, Int32.MinValue, 5));
			Assert.Equal(AuditableRandom.NextInt32(out t), AuditReplay.NextInt32(seed, E, t));
			Assert.Equal(AuditableRandom.NextInt32(7, out t), AuditReplay.NextInt32(seed, E, t, 7));
			Assert.Equal(AuditableRandom.NextInt32(-7, 7, out t), AuditReplay.NextInt32(seed, E, t, -7, 7));

			Assert.Equal(AuditableRandom.NextInt64(U, out t), AuditReplay.NextInt64(seed, U, t));
			Assert.Equal(AuditableRandom.NextInt64(U, 7L, out t), AuditReplay.NextInt64(seed, U, t, 7L));
			Assert.Equal(AuditableRandom.NextInt64(U, Int64.MinValue, 5L, out t), AuditReplay.NextInt64(seed, U, t, Int64.MinValue, 5L));
			Assert.Equal(AuditableRandom.NextInt64(out t), AuditReplay.NextInt64(seed, E, t));
			Assert.Equal(AuditableRandom.NextInt64(7L, out t), AuditReplay.NextInt64(seed, E, t, 7L));
			Assert.Equal(AuditableRandom.NextInt64(-7L, 7L, out t), AuditReplay.NextInt64(seed, E, t, -7L, 7L));

			Assert.Equal(AuditableRandom.NextUInt32(U, out t), AuditReplay.NextUInt32(seed, U, t));
			Assert.Equal(AuditableRandom.NextUInt32(U, 7u, out t), AuditReplay.NextUInt32(seed, U, t, 7u));
			Assert.Equal(AuditableRandom.NextUInt32(U, 3u, 9u, out t), AuditReplay.NextUInt32(seed, U, t, 3u, 9u));
			Assert.Equal(AuditableRandom.NextUInt32(out t), AuditReplay.NextUInt32(seed, E, t));
			Assert.Equal(AuditableRandom.NextUInt32(7u, out t), AuditReplay.NextUInt32(seed, E, t, 7u));
			Assert.Equal(AuditableRandom.NextUInt32(3u, 9u, out t), AuditReplay.NextUInt32(seed, E, t, 3u, 9u));

			Assert.Equal(AuditableRandom.NextUInt64(U, out t), AuditReplay.NextUInt64(seed, U, t));
			Assert.Equal(AuditableRandom.NextUInt64(U, 7UL, out t), AuditReplay.NextUInt64(seed, U, t, 7UL));
			Assert.Equal(AuditableRandom.NextUInt64(U, 3UL, 9UL, out t), AuditReplay.NextUInt64(seed, U, t, 3UL, 9UL));
			Assert.Equal(AuditableRandom.NextUInt64(out t), AuditReplay.NextUInt64(seed, E, t));
			Assert.Equal(AuditableRandom.NextUInt64(7UL, out t), AuditReplay.NextUInt64(seed, E, t, 7UL));
			Assert.Equal(AuditableRandom.NextUInt64(3UL, 9UL, out t), AuditReplay.NextUInt64(seed, E, t, 3UL, 9UL));

			Assert.Equal(AuditableRandom.NextDouble(U, out t), AuditReplay.NextDouble(seed, U, t));
			Assert.Equal(AuditableRandom.NextDouble(out t), AuditReplay.NextDouble(seed, E, t));
			Assert.Equal(AuditableRandom.NextSingle(U, out t), AuditReplay.NextSingle(seed, U, t));
			Assert.Equal(AuditableRandom.NextSingle(out t), AuditReplay.NextSingle(seed, E, t));
			Assert.Equal(AuditableRandom.Hits(U, 1, 3, out t), AuditReplay.Hits(seed, U, t, 1, 3));
			Assert.Equal(AuditableRandom.Hits(1, 3, out t), AuditReplay.Hits(seed, E, t, 1, 3));
			Assert.Equal(AuditableRandom.Hits(U, 0.3, out t), AuditReplay.Hits(seed, U, t, 0.3));
			Assert.Equal(AuditableRandom.Hits(0.3, out t), AuditReplay.Hits(seed, E, t, 0.3));
		}
	}

	/// <summary>tick을 버리는 짧은 오버로드는 재현할 수 없으므로 범위만 확인한다(인자가 뒤바뀐 위임을 잡는다).</summary>
	private static void VerifyOverloadsWithoutTickStayInRange()
	{
		const string U = "short-user";
		for (Int32 k = 0; k < 100; k++)
		{
			Assert.InRange(AuditableRandom.NextInt32(7), 0, 6);
			Assert.InRange(AuditableRandom.NextInt32(100, 107), 100, 106);
			Assert.InRange(AuditableRandom.NextInt32(U, 7), 0, 6);
			Assert.InRange(AuditableRandom.NextInt32(U, 100, 107), 100, 106);
			Assert.InRange(AuditableRandom.NextInt64(7L), 0L, 6L);
			Assert.InRange(AuditableRandom.NextInt64(100L, 107L), 100L, 106L);
			Assert.InRange(AuditableRandom.NextInt64(U, 7L), 0L, 6L);
			Assert.InRange(AuditableRandom.NextInt64(U, 100L, 107L), 100L, 106L);
			Assert.InRange(AuditableRandom.NextUInt32(7u), 0u, 6u);
			Assert.InRange(AuditableRandom.NextUInt32(100u, 107u), 100u, 106u);
			Assert.InRange(AuditableRandom.NextUInt32(U, 7u), 0u, 6u);
			Assert.InRange(AuditableRandom.NextUInt32(U, 100u, 107u), 100u, 106u);
			Assert.InRange(AuditableRandom.NextUInt64(7UL), 0UL, 6UL);
			Assert.InRange(AuditableRandom.NextUInt64(U, 7UL), 0UL, 6UL);
			Assert.InRange(AuditableRandom.NextUInt64(U, 100UL, 107UL), 100UL, 106UL);
			Assert.InRange(AuditableRandom.NextDouble(), 0.0, Math.BitDecrement(1.0));
			Assert.InRange(AuditableRandom.NextDouble(U), 0.0, Math.BitDecrement(1.0));
			Assert.InRange(AuditableRandom.NextSingle(), 0.0f, MathF.BitDecrement(1.0f));
			Assert.InRange(AuditableRandom.NextSingle(U), 0.0f, MathF.BitDecrement(1.0f));
			Assert.True(AuditableRandom.Hits(3, 3));
			Assert.False(AuditableRandom.Hits(U, 0, 3));
			Assert.True(AuditableRandom.Hits(1.0));
			Assert.False(AuditableRandom.Hits(U, 0.0));
		}
	}

	/// <summary>
	/// 블록의 모든 워드가 거부되면 새 tick으로 재시도하고 <b>성공한</b> tick을 돌려줘야 한다.
	/// 폭 2^63+1은 블록 전체가 거부될 확률이 약 1/256이라, 5000회면 재시도가 없을 확률이 약 3e-9다.
	/// resume이 10년 뒤라 같은 스레드의 tick은 발급마다 정확히 64씩 오르므로, 간격이 더 크면 재시도가 있었던 것이다.
	/// </summary>
	private static void VerifyFullyRejectedBlockRetriesWithNewTick(byte[] seed)
	{
		const UInt64 Range = (1UL << 63) + 1;
		Int32 retries = 0;
		AuditableRandom.NextUInt64("retry-user", out Int64 previous);
		for (Int32 k = 0; k < 5_000; k++)
		{
			UInt64 value = AuditableRandom.NextUInt64("retry-user", Range, out Int64 tick);
			Assert.Equal(value, AuditReplay.NextUInt64(seed, "retry-user", tick, Range));
			if (tick - previous > 64)
				retries++;
			previous = tick;
		}
		Assert.True(retries > 0, "블록 전체 거부 후 재시도가 한 번도 일어나지 않았다");
	}
}

/// <summary>
/// 부호 없는 범위 오버로드의 인자 검증. 검증은 RNG 상태 접근(FillBlock) 이전에 일어나므로
/// Initialize() 없이 독립 실행되며 전역 상태를 건드리지 않는다.
/// </summary>
public class UnsignedRangeValidationTests
{
	[Fact]
	public void NextUInt32_ZeroMax_Throws() =>
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditableRandom.NextUInt32(0u));

	[Fact]
	public void NextUInt64_ZeroMax_Throws() =>
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditableRandom.NextUInt64(0UL));

	[Fact]
	public void NextUInt32_MinNotLessThanMax_Throws() =>
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditableRandom.NextUInt32(5u, 5u));

	[Fact]
	public void NextUInt64_MinNotLessThanMax_Throws() =>
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditableRandom.NextUInt64(9UL, 8UL));

	[Fact]
	public void GetBlockChaCha20_NullUserId_Throws() =>
		// 명시 seed 경로는 Initialize와 무관하게 WriteUserIdHash에서 null을 거부한다.
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.GetBlockChaCha20(new byte[32], null!, 1L));

	[Fact]
	public void GetBlockChaCha20_NegativeTick_Throws() =>
		// 생성 경로는 음수 tick을 발급하지 않으므로 재현 경로의 음수는 손상된 감사 로그다.
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditableRandom.GetBlockChaCha20(new byte[32], "u", -1L));
}

/// <summary>
/// Hits 헬퍼의 인자 검증. 세 검증(denominator, numerator 부호, numerator≤denominator)은 모두
/// Next 호출(RNG 상태 접근) 이전에 일어나므로 Initialize() 없이 독립 실행되며 전역 상태를 건드리지 않는다.
/// </summary>
public class HitsValidationTests
{
	[Fact]
	public void Hits_ZeroDenominator_Throws() =>
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditableRandom.Hits(0, 0));

	[Fact]
	public void Hits_NegativeDenominator_Throws() =>
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditableRandom.Hits(0, -1));

	[Fact]
	public void Hits_NegativeNumerator_Throws() =>
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditableRandom.Hits(-1, 10));

	[Fact]
	public void Hits_NumeratorExceedsDenominator_Throws() =>
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditableRandom.Hits(11, 10));

	[Fact]
	public void Hits_NaNProbability_Throws() =>
		// NaN은 모든 비교가 거짓이라 조용히 0%가 되므로 명시적으로 거부해야 한다.
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditableRandom.Hits(double.NaN));

	[Fact]
	public void Hits_NegativeProbability_Throws() =>
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditableRandom.Hits(-0.001));

	[Fact]
	public void Hits_ProbabilityAboveOne_Throws() =>
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditableRandom.Hits(1.001));
}

/// <summary>
/// Shuffle 인자 검증. null 검증은 스왑(RNG 상태 접근) 이전에 일어나므로
/// 원소 수와 무관하게 즉시 던지며, Initialize() 없이 독립 실행된다.
/// </summary>
public class ShuffleValidationTests
{
	[Fact]
	public void NullUserId_Throws_EvenWhenNoSwapNeeded()
	{
		// 원소 1개(스왑 없음)여도 null userId는 일관되게 거부해야 한다.
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.Shuffle(null!, new Int32[1]));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.Shuffle(null!, new Int32[1].AsSpan()));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.Shuffle(null!, new List<Int32> { 1 }));
	}

	[Fact]
	public void NullCollection_Throws()
	{
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.Shuffle("u", (Int32[])null!));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.Shuffle("u", (IList<Int32>)null!));
	}
}

/// <summary>
/// 추출 메서드의 userId null 검증. tick은 프로세스 전역에서 유일한 자원이라
/// 실패할 호출이 이를 소모해서는 안 되므로, null 검증은 tick 발급(과 초기화 검사)보다 먼저 일어난다.
/// 그 순서 덕분에 Initialize() 없이도 InvalidOperationException이 아닌 ArgumentNullException이 나온다.
/// </summary>
public class NullUserIdValidationTests
{
	[Fact]
	public void NullUserId_ThrowsArgumentNull_BeforeConsumingTick()
	{
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.NextUInt32(null!, out _));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.NextUInt32(null!, 10u, out _));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.NextUInt64(null!, out _));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.NextUInt64(null!, 10UL, out _));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.NextInt32(null!, 10, out _));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.NextInt64(null!, 10L, out _));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.NextDouble(null!, out _));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.NextSingle(null!, out _));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.Hits(null!, 1, 2, out _));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.Hits(null!, 0.5, out _));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.GetBlockChaCha20(null!, new byte[64], out _));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.Fill(null!, new byte[16], out _));
	}

	[Fact]
	public void NullUserId_ThrowsArgumentNull_OnReplayPaths_BeforeInitializationCheck()
	{
		// 재현 경로도 인자 검증이 초기화 검사보다 먼저다. 전역 seed 경로는 Initialize 여부와 무관하게
		// InvalidOperationException이 아닌 ArgumentNullException이어야 한다.
		byte[] seed = new byte[32];
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.GetBlockChaCha20(null!, 1L));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.GetBlockChaCha20(null!, 1L, new byte[64]));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.Fill(null!, 1L, new byte[16]));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.GetBlockChaCha20(seed, null!, 1L));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.Fill(seed, null!, 1L, new byte[16]));
	}

	[Fact]
	public void Fill_EmptyDestination_IssuesNoTick_ButStillValidatesUserId()
	{
		// 만들 keystream이 없으면 Shuffle의 no-op과 같은 규칙: 초기화 없이도 성공하고 tick은 0(미발급)이다.
		AuditableRandom.Fill("u", Span<byte>.Empty, out Int64 tick);
		Assert.Equal(0L, tick);
		// 인자 검증은 버퍼 길이와 무관하게 한다.
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.Fill(null!, Span<byte>.Empty, out _));
		Assert.Throws<ArgumentException>(() => AuditableRandom.Fill("\uD800", Span<byte>.Empty, out _));
	}
}

/// <summary>
/// 생성 경로의 userId 서로게이트 검증. 짝 없는 서로게이트는 UTF-8 저장 시 U+FFFD로 치환되어 재현이 깨지므로
/// 생성 경로는 tick 발급(과 초기화 검사) 이전에 거부한다. 재현 경로는 과거 로그 호환을 위해 받아들인다.
/// Initialize() 없이 독립 실행된다.
/// </summary>
public class UserIdSurrogateValidationTests
{
	public static TheoryData<string> Malformed =>
	[
		"\uD800",            // high만
		"\uDC00",            // low만
		"a\uD800b",          // high 뒤에 일반 문자
		"\uDC00\uD800",      // 순서가 뒤바뀐 쌍
		"ok😀\uD83D", // 올바른 쌍 뒤에 남은 high
	];

	public static TheoryData<string> WellFormed =>
	[
		"",
		"user-123",
		"사용자",
		"😀",      // 😀 (올바른 서로게이트 쌍)
		"a😀b😀",
	];

	[Theory]
	[MemberData(nameof(Malformed), DisableDiscoveryEnumeration = true)]
	public void Malformed_IsRejected_OnGenerationPaths(string userId)
	{
		Assert.False(AuditableRandom.IsWellFormedUtf16(userId));
		Assert.Throws<ArgumentException>(() => AuditableRandom.NextUInt32(userId, out _));
		Assert.Throws<ArgumentException>(() => AuditableRandom.NextInt32(userId, 10, out _));
		Assert.Throws<ArgumentException>(() => AuditableRandom.NextDouble(userId, out _));
		Assert.Throws<ArgumentException>(() => AuditableRandom.Hits(userId, 1, 2, out _));
		Assert.Throws<ArgumentException>(() => AuditableRandom.GetBlockChaCha20(userId, new byte[64], out _));
		Assert.Throws<ArgumentException>(() => AuditableRandom.Fill(userId, new byte[16], out _));
		// 스왑이 없는 원소 1개여도 null userId와 마찬가지로 즉시 거부한다.
		Assert.Throws<ArgumentException>(() => AuditableRandom.Shuffle(userId, new Int32[1], out _));
		Assert.Throws<ArgumentException>(() => AuditableRandom.Shuffle(userId, new List<Int32> { 1 }, out _));
		Assert.Throws<ArgumentException>(() => AuditableRandom.Shuffle(userId, new Int32[1].AsSpan(), out _));
	}

	[Theory]
	[MemberData(nameof(Malformed), DisableDiscoveryEnumeration = true)]
	public void Malformed_IsAccepted_OnReplayPaths(string userId)
	{
		byte[] seed = new byte[32];
		Assert.Equal(64, AuditableRandom.GetBlockChaCha20(seed, userId, 1L).Length);
		AuditableRandom.Fill(seed, userId, 1L, new byte[100]);
		AuditableRandom.Shuffle(seed, userId, 1L, new Int32[10]);
	}

	[Theory]
	[MemberData(nameof(WellFormed))]
	public void WellFormed_IsAccepted(string userId)
	{
		Assert.True(AuditableRandom.IsWellFormedUtf16(userId));
		// 검증을 통과하면 다음 검사(초기화)로 넘어간다. 다른 테스트 클래스가 병렬로 Initialize할 수 있어
		// 성공/InvalidOperationException 둘 다 허용하고, ArgumentException만 아니면 된다.
		Exception? ex = Record.Exception(() => AuditableRandom.NextUInt32(userId, out _));
		Assert.IsNotType<ArgumentException>(ex);
	}
}

/// <summary>
/// Initialize 인자 검증. 검증 실패는 1회 한정 초기화 기회를 소모하지 않아야 하므로
/// (검증이 CAS보다 먼저 수행됨) 전역 초기화 여부와 무관하게 독립 실행된다.
/// </summary>
public class InitializeValidationTests
{
	[Fact]
	public void InvalidArguments_Throw_WithoutConsumingInit()
	{
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.Initialize((byte[])null!));
		Assert.Throws<ArgumentException>(() => AuditableRandom.Initialize(new byte[31]));          // 배열 오버로드
		Assert.Throws<ArgumentException>(() => AuditableRandom.Initialize(new byte[33].AsSpan())); // Span 오버로드
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditableRandom.Initialize(new byte[32].AsSpan(), -1L));

		// 상한 초과: 정상 발급 tick은 프로세스 시작 시각에서 출발해 발급 1회당 64씩만 오르므로
		// DateTime.MaxValue.Ticks에 닿지 않는다 — 초과 값은 손상된 기록이다.
		// 검사가 없으면 슬롯 바닥이 Int64 상단에 붙어 captured + SlotCount가 음수로 오버플로하고,
		// Math.Max가 시각 기준값을 고르면서 예외 없이 floor가 사라진다(A3 보장이 조용히 무효화된다).
		Assert.Throws<ArgumentOutOfRangeException>(
			() => AuditableRandom.Initialize(new byte[32].AsSpan(), DateTime.MaxValue.Ticks + 1));
		Assert.Throws<ArgumentOutOfRangeException>(
			() => AuditableRandom.Initialize(new byte[32], Int64.MaxValue));
	}
}

/// <summary>
/// 부동소수 유도식의 경계·정확도를 고정한다. 시프트 폭(24/53)이 각 타입이 반올림 없이 담을 수
/// 있는 최대치라는 근거를 실행 가능한 형태로 남긴다. 순수 산술이라 전역 상태와 무관하게 독립 실행된다.
/// </summary>
public class FloatingPointDerivationTests
{
	[Fact]
	public void NextSingle_Formula_IsExact_AndStaysBelowOne()
	{
		// raw의 양 극단으로 [0, 1) 반개구간을 확인한다.
		Assert.Equal(0.0f, (0u >> 8) * (1.0f / (1U << 24)));

		float max = (UInt32.MaxValue >> 8) * (1.0f / (1U << 24));
		Assert.Equal(1.0f - (1.0f / (1U << 24)), max); // = 1 − 2⁻²⁴, 정확히 표현됨
		Assert.True(max < 1.0f, "최댓값이 1.0f로 반올림되면 [0, 1) 계약이 깨진다");

		// 반올림이 없으므로 2²⁴를 도로 곱하면 원래 정수가 손실 없이 복원된다.
		foreach (UInt32 raw in new UInt32[] { 0u, 1u << 8, 0x7FFFFFFFu, 0x80000000u, UInt32.MaxValue })
		{
			float value = (raw >> 8) * (1.0f / (1U << 24));
			Assert.Equal(raw >> 8, (UInt32)(value * (1U << 24)));
		}
	}

	[Fact]
	public void TwentyFiveBits_WouldRound_WhichIsWhyTwentyFourIsTheCap()
	{
		// float의 유효자릿수는 24비트라 2²⁴를 넘는 홀수는 표현할 수 없다.
		// 25비트를 쓰면(raw >> 7) 이 반올림 때문에 분포가 균등하지 않게 된다.
		const UInt32 maxOf25Bits = (1u << 25) - 1; // 33,554,431
		Assert.NotEqual(maxOf25Bits, (UInt32)(float)maxOf25Bits);
		Assert.Equal(1u << 25, (UInt32)(float)maxOf25Bits); // 위로 반올림된다

		// 24비트까지는 모든 정수가 정확하다.
		const UInt32 maxOf24Bits = (1u << 24) - 1;
		Assert.Equal(maxOf24Bits, (UInt32)(float)maxOf24Bits);
	}

	[Fact]
	public void NextDouble_Formula_IsExact_AndStaysBelowOne()
	{
		Assert.Equal(0.0, (0UL >> 11) * (1.0 / (1UL << 53)));

		double max = (UInt64.MaxValue >> 11) * (1.0 / (1UL << 53));
		Assert.Equal(1.0 - (1.0 / (1UL << 53)), max);
		Assert.True(max < 1.0);

		foreach (UInt64 raw in new UInt64[] { 0UL, 1UL << 11, 0x7FFFFFFFFFFFFFFFUL, UInt64.MaxValue })
		{
			double value = (raw >> 11) * (1.0 / (1UL << 53));
			Assert.Equal(raw >> 11, (UInt64)(value * (1UL << 53)));
		}
	}
}

/// <summary>
/// Lemire multiply-shift 축소(TryReduce)의 경계 동작을 고정한다.
/// 순수 함수라 전역 상태와 무관하게 독립 실행된다.
/// </summary>
public class TryReduceTests
{
	[Fact]
	public void Range1_AlwaysAcceptsAsZero()
	{
		foreach (UInt32 raw in new UInt32[] { 0u, 1u, 12345u, UInt32.MaxValue })
		{
			Assert.True(AuditableRandom.TryReduce(raw, 1u, out UInt32 v));
			Assert.Equal(0u, v);
		}
		foreach (UInt64 raw in new UInt64[] { 0UL, 1UL, 12345UL, UInt64.MaxValue })
		{
			Assert.True(AuditableRandom.TryReduce(raw, 1UL, out UInt64 v));
			Assert.Equal(0UL, v);
		}
	}

	[Fact]
	public void PowerOfTwoRange_NeverRejects_MapsToHighBits()
	{
		// 2^k 범위는 threshold = 2^N mod 2^k = 0이라 어떤 raw도 거부되지 않고 상위 비트로 사상된다.
		foreach (UInt32 raw in new UInt32[] { 0u, 1u, 0x7FFFFFFFu, 0x80000000u, UInt32.MaxValue })
		{
			Assert.True(AuditableRandom.TryReduce(raw, 1u << 31, out UInt32 v));
			Assert.Equal(raw >> 1, v);
		}
		foreach (UInt64 raw in new UInt64[] { 0UL, 1UL, UInt64.MaxValue })
		{
			Assert.True(AuditableRandom.TryReduce(raw, 1UL << 63, out UInt64 v));
			Assert.Equal(raw >> 1, v);
		}
	}

	[Fact]
	public void RejectionBoundary_Range3()
	{
		// range=3: threshold = 2^32 mod 3 = 1. product 하위 워드(low)가 1 미만인 raw만 거부된다.
		Assert.False(AuditableRandom.TryReduce(0u, 3u, out _));          // low=0 → 거부
		Assert.True(AuditableRandom.TryReduce(1u, 3u, out UInt32 v32));  // low=3 → 수락
		Assert.Equal(0u, v32);
		Assert.True(AuditableRandom.TryReduce(UInt32.MaxValue, 3u, out v32));
		Assert.Equal(2u, v32);

		// 64비트도 threshold = 2^64 mod 3 = 1로 동일한 경계.
		Assert.False(AuditableRandom.TryReduce(0UL, 3UL, out _));
		Assert.True(AuditableRandom.TryReduce(1UL, 3UL, out UInt64 v64));
		Assert.Equal(0UL, v64);
		Assert.True(AuditableRandom.TryReduce(UInt64.MaxValue, 3UL, out v64));
		Assert.Equal(2UL, v64);
	}

	[Fact]
	public void AcceptedValues_AlwaysInRange()
	{
		Random rng = new(20260612); // 결정론적 재현을 위한 고정 시드
		UInt32[] ranges32 = [2u, 3u, 7u, 100u, 1000u, 1u << 20, UInt32.MaxValue];
		UInt64[] ranges64 = [2UL, 3UL, 1000UL, 1UL << 40, UInt64.MaxValue];
		for (Int32 k = 0; k < 10_000; k++)
		{
			UInt32 raw32 = (UInt32)rng.NextInt64(0, 1L << 32);
			foreach (UInt32 range in ranges32)
			{
				if (AuditableRandom.TryReduce(raw32, range, out UInt32 v))
					Assert.True(v < range, $"raw={raw32} range={range} value={v}");
			}

			UInt64 raw64 = (UInt64)rng.NextInt64() ^ ((UInt64)rng.NextInt64() << 32);
			foreach (UInt64 range in ranges64)
			{
				if (AuditableRandom.TryReduce(raw64, range, out UInt64 v))
					Assert.True(v < range, $"raw={raw64} range={range} value={v}");
			}
		}
	}
}

/// <summary>
/// 임의 길이 Fill의 멀티블록 규약(블록당 counter+1, 접두 일관성)을 검증한다.
/// 명시 seed 경로라 Initialize() 없이 독립 실행된다.
/// </summary>
public class FillTests
{
	private static byte[] Seed()
	{
		byte[] s = new byte[32];
		for (Int32 i = 0; i < 32; i++)
			s[i] = (byte)(0x90 + i);
		return s;
	}

	[Fact]
	public void FirstBlock_MatchesGetBlock()
	{
		byte[] seed = Seed();
		byte[] block = AuditableRandom.GetBlockChaCha20(seed, "fill-user", 42L);

		byte[] filled = new byte[200];
		AuditableRandom.Fill(seed, "fill-user", 42L, filled);

		Assert.Equal(block, filled[..64]);
		// 두 번째 블록(counter+1)은 첫 블록과 달라야 한다.
		Assert.NotEqual(block, filled[64..128]);
	}

	[Fact]
	public void ShorterLength_IsPrefixOfLonger()
	{
		byte[] seed = Seed();
		byte[] longOut = new byte[300];
		AuditableRandom.Fill(seed, "fill-user", 7L, longOut);

		byte[] shortOut = new byte[100]; // 64바이트 미만 꼬리 경로 포함
		AuditableRandom.Fill(seed, "fill-user", 7L, shortOut);

		Assert.Equal(longOut[..100], shortOut);
	}

	[Fact]
	public void NegativeTick_Throws() =>
		Assert.Throws<ArgumentOutOfRangeException>(() =>
			AuditableRandom.Fill(Seed(), "u", -1L, new byte[10]));
}

/// <summary>
/// 무할당 Span 출력 오버로드 검증. byte[] 오버로드와 바이트 단위로 일치하고, 너무 작은 버퍼는 거부해야 한다.
/// 명시 seed 경로라 Initialize() 없이 독립 실행된다.
/// </summary>
public class SpanBlockOverloadTests
{
	private static byte[] Seed()
	{
		byte[] s = new byte[32];
		for (Int32 i = 0; i < 32; i++)
			s[i] = (byte)(0xA0 + i);
		return s;
	}

	[Fact]
	public void SpanOverload_MatchesByteArrayOverload()
	{
		byte[] seed = Seed();
		byte[] viaArray = AuditableRandom.GetBlockChaCha20(seed, "u", 42L);

		Span<byte> viaSpan = stackalloc byte[64];
		AuditableRandom.GetBlockChaCha20(seed, "u", 42L, viaSpan);

		Assert.Equal(viaArray, viaSpan.ToArray());
	}

	[Fact]
	public void SpanOverload_TooSmallDestination_Throws() =>
		Assert.Throws<ArgumentException>(() =>
			AuditableRandom.GetBlockChaCha20(Seed(), "u", 42L, new byte[63]));
}

/// <summary>
/// Shuffle 순열 재현(AUDIT.md §4). 명시 seed 경로만 쓰므로 전역 Initialize와 무관하게 독립 실행된다.
/// </summary>
public class ShuffleReproductionTests
{
	private static byte[] Seed()
	{
		byte[] s = new byte[32];
		for (Int32 i = 0; i < s.Length; i++)
			s[i] = (byte)(i * 7 + 1);
		return s;
	}

	/// <summary>
	/// AUDIT.md §4를 스펙 그대로 재구현한다. keystream은 <c>Fill</c>(§2.4의 counter 증가 규칙)로 얻으므로
	/// Shuffle 구현과 코드를 공유하지 않는다 — 셔플이 정말 "tick 하나 + counter 증가"로 유도되는지
	/// 독립적으로 검증하는 것이 목적이다.
	/// </summary>
	private static Int32[] ReproducePerSpec(byte[] seed, string userId, Int64 tick, Int32 n)
	{
		// n=2000이면 워드가 2000개 남짓 필요하다. 거부를 넉넉히 감안해 32KiB(8192워드)를 뽑아 둔다.
		byte[] stream = new byte[64 * 512];
		AuditableRandom.Fill(seed, userId, tick, stream);

		Int32[] a = Enumerable.Range(0, n).ToArray();
		Int32 pos = 0;
		for (Int32 i = n - 1; i > 0; --i)
		{
			UInt32 range = (UInt32)(i + 1);
			while (true)
			{
				UInt32 raw = BinaryPrimitives.ReadUInt32BigEndian(stream.AsSpan(pos, 4));
				pos += 4;
				UInt64 product = (UInt64)raw * range;
				UInt32 low = (UInt32)product;
				if (low >= range || low >= unchecked(0u - range) % range)
				{
					Int32 j = (Int32)(product >> 32);
					(a[i], a[j]) = (a[j], a[i]);
					break;
				}
			}
		}
		return a;
	}

	[Theory]
	[InlineData(2)]
	[InlineData(17)]
	[InlineData(64)]    // 정확히 4블록 경계 근처
	[InlineData(500)]
	[InlineData(2000)]  // 멀티블록(counter 증가)이 확실히 일어나는 크기
	public void ExplicitSeed_MatchesAuditSpec(Int32 n)
	{
		byte[] seed = Seed();
		Int32[] actual = Enumerable.Range(0, n).ToArray();
		AuditableRandom.Shuffle(seed, "spec-user", 424242L, actual);

		Assert.Equal(ReproducePerSpec(seed, "spec-user", 424242L, n), actual);
		Assert.Equal(Enumerable.Range(0, n), actual.OrderBy(x => x)); // 유효 순열
	}

	[Fact]
	public void CounterWrap_MatchesAuditSpec()
	{
		// 시작 counter가 2^32 직전이라 n=2000(약 125블록)이면 셔플 도중 counter가 랩한다.
		// ShuffleStream의 랩이 Fill(§2.4)과 같은 규칙(같은 nonce, counter 0부터)인지 확인한다.
		const Int32 N = 2000;
		byte[] seed = Seed();
		Int32[] actual = Enumerable.Range(0, N).ToArray();
		AuditableRandom.Shuffle(seed, CounterWrapFixture.UserId, 424242L, actual);

		Assert.Equal(ReproducePerSpec(seed, CounterWrapFixture.UserId, 424242L, N), actual);
	}

	[Fact]
	public void SameTick_ReproducesIdentically_AndDifferentTickDiverges()
	{
		byte[] seed = Seed();
		Int32[] a = Enumerable.Range(0, 300).ToArray();
		Int32[] b = Enumerable.Range(0, 300).ToArray();
		Int32[] c = Enumerable.Range(0, 300).ToArray();

		AuditableRandom.Shuffle(seed, "u", 99L, a);
		AuditableRandom.Shuffle(seed, "u", 99L, b);
		AuditableRandom.Shuffle(seed, "u", 100L, c);

		Assert.Equal(a, b);
		Assert.NotEqual(a, c);
	}

	[Fact]
	public void DifferentUserId_Diverges()
	{
		byte[] seed = Seed();
		Int32[] a = Enumerable.Range(0, 300).ToArray();
		Int32[] b = Enumerable.Range(0, 300).ToArray();

		AuditableRandom.Shuffle(seed, "alice", 99L, a);
		AuditableRandom.Shuffle(seed, "bob", 99L, b);

		Assert.NotEqual(a, b);
	}

	[Fact]
	public void ListAndSpanAndArrayOverloads_Agree()
	{
		byte[] seed = Seed();
		Int32[] viaArray = Enumerable.Range(0, 300).ToArray();
		List<Int32> viaList = Enumerable.Range(0, 300).ToList();
		// List<T>는 Span 경로로 넘어가므로, 그 경로를 우회하는 IList 구현으로도 확인한다.
		IList<Int32> viaIList = new System.Collections.ObjectModel.Collection<Int32>(
			Enumerable.Range(0, 300).ToList());
		Span<Int32> viaSpan = Enumerable.Range(0, 300).ToArray();

		AuditableRandom.Shuffle(seed, "u", 7L, viaArray);
		AuditableRandom.Shuffle(seed, "u", 7L, viaList);
		AuditableRandom.Shuffle(seed, "u", 7L, viaIList);
		AuditableRandom.Shuffle(seed, "u", 7L, viaSpan);

		Assert.Equal(viaArray, viaList);
		Assert.Equal(viaArray, viaIList);
		Assert.Equal(viaArray, viaSpan.ToArray());
	}

	[Fact]
	public void CovariantArray_ShufflesViaIListPath_AndAgreesWithExactArray()
	{
		// string[]를 object[]/IList<object>로 넘기면 Span<object>를 만들 수 없다(ArrayTypeMismatchException).
		// 예외 없이 IList 경로로 셔플되어야 하며, 순열은 정확한 타입의 배열과 같아야 한다.
		byte[] seed = Seed();
		string[] expected = Enumerable.Range(0, 300).Select(i => i.ToString()).ToArray();
		object[] viaArray = Enumerable.Range(0, 300).Select(i => i.ToString()).ToArray();
		IList<object> viaIList = Enumerable.Range(0, 300).Select(i => i.ToString()).ToArray();

		AuditableRandom.Shuffle(seed, "u", 7L, expected);
		AuditableRandom.Shuffle(seed, "u", 7L, viaArray);
		AuditableRandom.Shuffle(seed, "u", 7L, viaIList);

		Assert.Equal(expected, viaArray);
		Assert.Equal(expected, viaIList);
	}

	[Fact]
	public void InvalidArguments_Throw()
	{
		byte[] seed = Seed();
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.Shuffle(null!, "u", 1L, new Int32[4]));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.Shuffle(seed, null!, 1L, new Int32[4]));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.Shuffle(seed, "u", 1L, (Int32[])null!));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.Shuffle(seed, "u", 1L, (IList<Int32>)null!));
		Assert.Throws<ArgumentException>(() => AuditableRandom.Shuffle(new byte[31], "u", 1L, new Int32[4]));
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditableRandom.Shuffle(seed, "u", -1L, new Int32[4]));
		// 전역 키 재현 경로의 음수 tick도 거부한다(Initialize 여부와 무관하게 인자 검증이 먼저다).
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditableRandom.Shuffle("u", -1L, new Int32[4]));
		Assert.Throws<ArgumentNullException>(() => AuditableRandom.Shuffle(null!, 1L, new Int32[4]));
	}
}

/// <summary>
/// Stopwatch 경과분 → 100ns 환산. 실행 플랫폼은 세 경로(항등·정수 나눗셈·부동소수 곱) 중
/// 하나만 타므로, 주파수를 인자로 받는 internal 오버로드로 나머지 경로도 검증한다.
/// 순수 산술이라 전역 상태와 무관하게 독립 실행된다.
/// </summary>
public class TickConversionTests
{
	// 실제로 만날 법한 경과분(0부터 1GHz에서 하루가 넘는 값까지) + 나눗수 경계값.
	private static readonly Int64[] Elapsed =
	[
		0L, 1L, 9L, 99L, 100L, 101L, 999L, 1_000L, 12_345L,
		1_000_000L, 987_654_321L, 1_000_000_000L, 86_400_000_000_000L, 100_000_000_000_000L,
	];

	private static Int64 ExactTruncated(Int64 elapsed, Int64 frequency) =>
		(Int64)(new BigInteger(elapsed) * 10_000_000 / frequency);

	[Theory]
	[InlineData(10_000_000L)]      // Windows QPC — 항등 경로
	[InlineData(1_000_000_000L)]   // Linux nanosecond 타임스탬프 — 정수 나눗셈 경로
	[InlineData(100_000_000L)]
	[InlineData(20_000_000L)]
	public void IntegerPaths_AreExact(Int64 frequency)
	{
		// 항등/정수 나눗셈 경로는 근사가 아니라 정확해야 한다.
		foreach (Int64 e in Elapsed)
			Assert.Equal(ExactTruncated(e, frequency), AuditableRandom.ToHundredNanoseconds(e, frequency));
	}

	[Theory]
	[InlineData(1_000_000_000L)]
	[InlineData(100_000_000L)]
	[InlineData(20_000_000L)]
	public void IntegerPaths_MatchFormerFloatingPointPath(Int64 frequency)
	{
		// 정수 fast path 도입 전의 유일한 경로였던 부동소수 곱과 값이 같아야 한다.
		// (같지 않으면 Linux에서 tick 환산 결과가 조용히 바뀌는 셈이다.)
		double scale = 10_000_000.0 / frequency;
		foreach (Int64 e in Elapsed)
			Assert.Equal((Int64)(e * scale), AuditableRandom.ToHundredNanoseconds(e, frequency));
	}

	[Theory]
	[InlineData(3_579_545L)]   // 옛 PC 타이머 — 10MHz의 배수가 아니라 부동소수 곱 경로
	[InlineData(1_193_182L)]
	[InlineData(24_000_000L)]
	public void NonMultipleFrequency_FallsBackToFloatingPoint_AndStaysClose(Int64 frequency)
	{
		Assert.Equal(0L, AuditableRandom.TickDivisorFor(frequency)); // 정수 경로 없음
		foreach (Int64 e in Elapsed)
		{
			Int64 actual = AuditableRandom.ToHundredNanoseconds(e, frequency);
			Int64 exact = ExactTruncated(e, frequency);
			// double 유효자릿수(53비트) 한계만큼의 오차만 허용한다.
			Int64 tolerance = Math.Max(1L, exact >> 40);
			Assert.InRange(actual, exact - tolerance, exact + tolerance);
		}
	}

	[Fact]
	public void TickDivisorFor_SelectsIntegerPathOnlyForProperMultiples()
	{
		Assert.Equal(0L, AuditableRandom.TickDivisorFor(10_000_000L));    // 항등은 나눗셈 대신 항등 분기
		Assert.Equal(100L, AuditableRandom.TickDivisorFor(1_000_000_000L));
		Assert.Equal(10L, AuditableRandom.TickDivisorFor(100_000_000L));
		Assert.Equal(0L, AuditableRandom.TickDivisorFor(3_579_545L));
		Assert.Equal(0L, AuditableRandom.TickDivisorFor(1_000_000L));     // 10MHz 미만은 배수가 아니다
	}
}
