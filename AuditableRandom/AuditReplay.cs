using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace Witness;

/// <summary>
/// 감사 로그의 <c>(seed, userId, tick)</c>과 추출 인자로 <see cref="AuditableRandom"/>이 뽑은 <b>값</b>을 재현한다.
/// 메서드 이름과 범위 인자가 생성 메서드와 같으므로, 로그에 남은 호출을 그대로 옮겨 결과를 대조하면 된다.
/// </summary>
/// <remarks>
/// <b>재현 전용이다.</b> <c>tick</c>은 라이브러리가 발급해 감사 로그에 저장해 둔 값이어야 한다. 임의로 정한 tick으로
/// 새 난수를 만들면 nonce 유일성이 깨진다. 새 난수는 <see cref="AuditableRandom"/>으로 뽑는다.
/// <para>전역 상태와 무관하게 동작하므로 <c>Initialize()</c> 없이 호출할 수 있고 스레드 안전하다.</para>
/// <para>모든 메서드는 다음 예외를 던진다.</para>
/// <list type="bullet">
/// <item><description><see cref="ArgumentNullException"/>: seed 또는 userId가 null인 경우</description></item>
/// <item><description><see cref="ArgumentException"/>: seed가 32바이트가 아닌 경우</description></item>
/// <item><description><see cref="ArgumentOutOfRangeException"/>: tick이 음수이거나 범위·확률 인자가 잘못된 경우</description></item>
/// <item><description><see cref="InvalidDataException"/>: 그 tick의 블록에서 값이 나올 수 없는 경우. 생성 경로는 값이 나온
/// tick만 돌려주므로 seed·userId·tick·범위 중 하나가 생성 당시와 다르다는 뜻이다. 반대로 예외가 없다고 해서
/// 입력이 맞다는 보장은 없다 — 기록된 결과와 대조해야 한다.</description></item>
/// </list>
/// <para>
/// 유도식은 docs/AUDIT.md §3을 따른다. 1.2607.1 이하 버전이 뽑은 <c>NextSingle</c>은 식이 달라
/// 이 클래스로 재현되지 않는다(AUDIT.md §6). 블록·Fill·Shuffle의 재현은 <see cref="AuditableRandom"/>의
/// seed를 받는 오버로드를 쓴다.
/// </para>
/// </remarks>
// stackalloc 버퍼(블록 64B)는 읽기 전에 항상 전부 덮어쓰므로 zero-init을 생략한다.
[SkipLocalsInit]
public static class AuditReplay
{
	private const Int32 BlockSize = 64;

	/// <summary><see cref="AuditableRandom.NextUInt32(string, out Int64)"/>(전 범위)의 결과를 재현한다.</summary>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 tick</param>
	public static UInt32 NextUInt32(byte[] seed, string userId, Int64 tick)
	{
		Span<byte> block = stackalloc byte[BlockSize];
		AuditableRandom.GetBlockChaCha20(seed, userId, tick, block);
		return BinaryPrimitives.ReadUInt32BigEndian(block);
	}

	/// <summary><see cref="AuditableRandom.NextUInt32(string, UInt32, out Int64)"/>의 결과를 재현한다.</summary>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 tick</param>
	/// <param name="maxExclusive">생성 당시의 상한(미포함)</param>
	public static UInt32 NextUInt32(byte[] seed, string userId, Int64 tick, UInt32 maxExclusive)
	{
		ArgumentOutOfRangeException.ThrowIfZero(maxExclusive);
		Span<byte> block = stackalloc byte[BlockSize];
		AuditableRandom.GetBlockChaCha20(seed, userId, tick, block);
		if (!AuditableRandom.TryReduceBlock(block, maxExclusive, out UInt32 value))
			ThrowNoAcceptedWord();
		return value;
	}

	/// <summary><see cref="AuditableRandom.NextUInt32(string, UInt32, UInt32, out Int64)"/>의 결과를 재현한다.</summary>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 tick</param>
	/// <param name="minInclusive">생성 당시의 하한(포함)</param>
	/// <param name="maxExclusive">생성 당시의 상한(미포함)</param>
	public static UInt32 NextUInt32(byte[] seed, string userId, Int64 tick, UInt32 minInclusive, UInt32 maxExclusive)
	{
		ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(minInclusive, maxExclusive);
		return minInclusive + NextUInt32(seed, userId, tick, maxExclusive - minInclusive);
	}

	/// <summary><see cref="AuditableRandom.NextInt32(string, out Int64)"/>(전 범위)의 결과를 재현한다.</summary>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 tick</param>
	public static Int32 NextInt32(byte[] seed, string userId, Int64 tick) =>
		unchecked((Int32)NextUInt32(seed, userId, tick));

	/// <summary><see cref="AuditableRandom.NextInt32(string, Int32, out Int64)"/>의 결과를 재현한다.</summary>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 tick</param>
	/// <param name="maxExclusive">생성 당시의 상한(미포함)</param>
	public static Int32 NextInt32(byte[] seed, string userId, Int64 tick, Int32 maxExclusive)
	{
		ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxExclusive);
		return (Int32)NextUInt32(seed, userId, tick, (UInt32)maxExclusive);
	}

	/// <summary><see cref="AuditableRandom.NextInt32(string, Int32, Int32, out Int64)"/>의 결과를 재현한다.</summary>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 tick</param>
	/// <param name="minInclusive">생성 당시의 하한(포함)</param>
	/// <param name="maxExclusive">생성 당시의 상한(미포함)</param>
	public static Int32 NextInt32(byte[] seed, string userId, Int64 tick, Int32 minInclusive, Int32 maxExclusive)
	{
		ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(minInclusive, maxExclusive);
		// 차이가 부호 있는 범위를 넘어도 2의 보수 연산으로 정확한 폭과 결과를 얻는다.
		UInt32 range = unchecked((UInt32)(maxExclusive - minInclusive));
		return unchecked(minInclusive + (Int32)NextUInt32(seed, userId, tick, range));
	}

	/// <summary><see cref="AuditableRandom.NextUInt64(string, out Int64)"/>(전 범위)의 결과를 재현한다.</summary>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 tick</param>
	public static UInt64 NextUInt64(byte[] seed, string userId, Int64 tick)
	{
		Span<byte> block = stackalloc byte[BlockSize];
		AuditableRandom.GetBlockChaCha20(seed, userId, tick, block);
		return BinaryPrimitives.ReadUInt64BigEndian(block);
	}

	/// <summary><see cref="AuditableRandom.NextUInt64(string, UInt64, out Int64)"/>의 결과를 재현한다.</summary>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 tick</param>
	/// <param name="maxExclusive">생성 당시의 상한(미포함)</param>
	public static UInt64 NextUInt64(byte[] seed, string userId, Int64 tick, UInt64 maxExclusive)
	{
		ArgumentOutOfRangeException.ThrowIfZero(maxExclusive);
		Span<byte> block = stackalloc byte[BlockSize];
		AuditableRandom.GetBlockChaCha20(seed, userId, tick, block);
		if (!AuditableRandom.TryReduceBlock(block, maxExclusive, out UInt64 value))
			ThrowNoAcceptedWord();
		return value;
	}

	/// <summary><see cref="AuditableRandom.NextUInt64(string, UInt64, UInt64, out Int64)"/>의 결과를 재현한다.</summary>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 tick</param>
	/// <param name="minInclusive">생성 당시의 하한(포함)</param>
	/// <param name="maxExclusive">생성 당시의 상한(미포함)</param>
	public static UInt64 NextUInt64(byte[] seed, string userId, Int64 tick, UInt64 minInclusive, UInt64 maxExclusive)
	{
		ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(minInclusive, maxExclusive);
		return minInclusive + NextUInt64(seed, userId, tick, maxExclusive - minInclusive);
	}

	/// <summary><see cref="AuditableRandom.NextInt64(string, out Int64)"/>(전 범위)의 결과를 재현한다.</summary>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 tick</param>
	public static Int64 NextInt64(byte[] seed, string userId, Int64 tick) =>
		unchecked((Int64)NextUInt64(seed, userId, tick));

	/// <summary><see cref="AuditableRandom.NextInt64(string, Int64, out Int64)"/>의 결과를 재현한다.</summary>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 tick</param>
	/// <param name="maxExclusive">생성 당시의 상한(미포함)</param>
	public static Int64 NextInt64(byte[] seed, string userId, Int64 tick, Int64 maxExclusive)
	{
		ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxExclusive);
		return (Int64)NextUInt64(seed, userId, tick, (UInt64)maxExclusive);
	}

	/// <summary><see cref="AuditableRandom.NextInt64(string, Int64, Int64, out Int64)"/>의 결과를 재현한다.</summary>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 tick</param>
	/// <param name="minInclusive">생성 당시의 하한(포함)</param>
	/// <param name="maxExclusive">생성 당시의 상한(미포함)</param>
	public static Int64 NextInt64(byte[] seed, string userId, Int64 tick, Int64 minInclusive, Int64 maxExclusive)
	{
		ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(minInclusive, maxExclusive);
		// 차이가 부호 있는 범위를 넘어도 2의 보수 연산으로 정확한 폭과 결과를 얻는다.
		UInt64 range = unchecked((UInt64)(maxExclusive - minInclusive));
		return unchecked(minInclusive + (Int64)NextUInt64(seed, userId, tick, range));
	}

	/// <summary><see cref="AuditableRandom.NextDouble(string, out Int64)"/>의 결과를 비트 단위로 재현한다.</summary>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 tick</param>
	public static double NextDouble(byte[] seed, string userId, Int64 tick)
	{
		Span<byte> block = stackalloc byte[BlockSize];
		AuditableRandom.GetBlockChaCha20(seed, userId, tick, block);
		return AuditableRandom.DoubleFromBlock(block);
	}

	/// <summary><see cref="AuditableRandom.NextSingle(string, out Int64)"/>의 결과를 비트 단위로 재현한다.</summary>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 tick</param>
	public static float NextSingle(byte[] seed, string userId, Int64 tick)
	{
		Span<byte> block = stackalloc byte[BlockSize];
		AuditableRandom.GetBlockChaCha20(seed, userId, tick, block);
		return AuditableRandom.SingleFromBlock(block);
	}

	/// <summary><see cref="AuditableRandom.Hits(string, Int32, Int32, out Int64)"/>의 결과를 재현한다.</summary>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 tick</param>
	/// <param name="numerator">생성 당시의 분자</param>
	/// <param name="denominator">생성 당시의 분모</param>
	public static bool Hits(byte[] seed, string userId, Int64 tick, Int32 numerator, Int32 denominator)
	{
		ArgumentOutOfRangeException.ThrowIfNegativeOrZero(denominator);
		ArgumentOutOfRangeException.ThrowIfNegative(numerator);
		ArgumentOutOfRangeException.ThrowIfGreaterThan(numerator, denominator);
		return NextInt32(seed, userId, tick, denominator) < numerator;
	}

	/// <summary><see cref="AuditableRandom.Hits(string, double, out Int64)"/>의 결과를 재현한다.</summary>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 tick</param>
	/// <param name="probability">생성 당시의 확률</param>
	public static bool Hits(byte[] seed, string userId, Int64 tick, double probability)
	{
		if (!(probability >= 0.0 && probability <= 1.0))
		{
			throw new ArgumentOutOfRangeException(nameof(probability), probability,
				"확률은 [0, 1] 범위여야 하며 NaN일 수 없다.");
		}
		return NextDouble(seed, userId, tick) < probability;
	}

	private static void ThrowNoAcceptedWord() =>
		throw new InvalidDataException(
			"이 tick의 블록에는 수락되는 워드가 없습니다. seed·userId·tick·범위 중 하나가 생성 당시와 다릅니다.");
}
