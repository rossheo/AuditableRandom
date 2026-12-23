using Witness;

namespace Witness.Tests;

/// <summary><see cref="AuditReplay"/>의 인자 검증. 명시 seed 경로라 Initialize() 없이 독립 실행된다.</summary>
public class AuditReplayTests
{
	private static readonly byte[] Seed = new byte[32];

	[Fact]
	public void InvalidArguments_Throw()
	{
		Assert.Throws<ArgumentNullException>(() => AuditReplay.NextInt32(null!, "u", 1L));
		Assert.Throws<ArgumentNullException>(() => AuditReplay.NextInt32(Seed, null!, 1L));
		Assert.Throws<ArgumentException>(() => AuditReplay.NextDouble(new byte[31], "u", 1L));
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditReplay.NextSingle(Seed, "u", -1L));
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditReplay.NextUInt32(Seed, "u", 1L, 0u));
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditReplay.NextUInt64(Seed, "u", 1L, 5UL, 5UL));
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditReplay.NextInt32(Seed, "u", 1L, 0));
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditReplay.NextInt64(Seed, "u", 1L, 3L, 2L));
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditReplay.Hits(Seed, "u", 1L, 3, 2));
		Assert.Throws<ArgumentOutOfRangeException>(() => AuditReplay.Hits(Seed, "u", 1L, double.NaN));
	}

	[Fact]
	public void TickWithNoAcceptedWord_ThrowsInvalidData()
	{
		// 폭 2^63+1은 워드가 약 1/2로 거부되어 블록 전체(8워드)가 거부될 확률이 약 1/256이다.
		// 생성 경로는 이런 tick을 버리고 새 tick으로 재시도하므로, 재현에서 만나면 입력이 잘못된 것이다.
		const UInt64 Range = (1UL << 63) + 1;
		Int64 rejected = Enumerable.Range(1, 10_000).First(t =>
			!AuditableRandom.TryReduceBlock(AuditableRandom.GetBlockChaCha20(Seed, "u", t), Range, out UInt64 _));
		Assert.Throws<InvalidDataException>(() => AuditReplay.NextUInt64(Seed, "u", rejected, Range));
	}
}
