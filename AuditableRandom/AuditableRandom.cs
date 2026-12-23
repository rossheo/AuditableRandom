using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Hashing;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;

namespace Witness;

/// <summary>
/// ChaCha20 기반 감사 가능(재현 가능) 난수 생성기. 각 추출은 고유 <c>tick</c>을 함께 산출하며,
/// 등록된 seed와 <c>(userId, tick)</c>만으로 keystream을 바이트 단위로 재현할 수 있다.
/// 전역 seed 경로를 쓰기 전 <see cref="Initialize(byte[])"/>를 프로세스당 한 번 호출해야 한다.
/// </summary>
/// <remarks>
/// 정수·부동소수 메서드는 공통 오버로드 규약을 따른다.
/// <list type="bullet">
/// <item><description>userId 생략 시 빈 사용자, 지정 시 결과를 해당 사용자에 바인딩한다(null이면 <see cref="ArgumentNullException"/>).
/// userId는 UTF-16 코드 단위 그대로 해싱되므로 감사 로그에 <b>정규화 없이 원본 그대로</b> 저장해야 한다.
/// 짝이 맞지 않는 서로게이트가 든 userId는 저장 중 치환되어 재현이 깨지므로, 생성 경로에서
/// <see cref="ArgumentException"/>으로 거부한다(재현 경로는 과거 로그 호환을 위해 받아들인다).</description></item>
/// <item><description><c>out Int64 tick</c> 생략 시 tick을 버리고, 지정 시 감사 로그 저장용 tick을 받는다.</description></item>
/// <item><description>정수 범위는 <c>[0, maxExclusive)</c> 또는 <c>[minInclusive, maxExclusive)</c>이며 모듈로 편향이 없다.</description></item>
/// <item><description>잘못된 범위(max ≤ 0, min ≥ max 등)는 <see cref="ArgumentOutOfRangeException"/>을 던진다.</description></item>
/// <item><description>tick은 프로세스 전역에서 유일하며, 프로세스 시작 시각(UTC)을 기준으로 한
/// <see cref="DateTime.Ticks"/>(100ns) 단위 값이라 감사 로그의 tick으로 추출 시각을 <b>대략</b>
/// 역산할 수 있다. 정밀한 시각원으로 쓰지 말 것 — 역산값은 실제 추출 시각보다 최대 6.4µs
/// 이르거나(하위 6비트가 슬롯 번호라 절삭된다), 추출이 몰리면 <b>상한 없이 늦을</b> 수 있다.
/// 슬롯 카운터가 <b>시각 기준값</b>(프로세스 시작 시각 + 경과분)을 앞질러 달릴 때 tick이 그 카운터를
/// 따라가기 때문이다.</description></item>
/// <item><description>tick은 <b>같은 스레드 안에서만</b> 발급 순서대로 증가한다. 스레드가 다르면 tick의
/// 대소로 발급 순서를 판단할 수 없다(추출이 몰리면 슬롯 카운터가 시각 기준값을 앞질러 달리고, 얼마나
/// 앞서는지는 슬롯마다 다르다). 감사 재현은 tick 값 자체만 쓰므로 영향이 없고,
/// <c>resumeAfterTick</c>도 최댓값만 필요해 영향이 없다.</description></item>
/// </list>
/// 정적 메서드는 스레드 안전하다. tick 발급은 원자적이며, 전역 카운터 하나가 아니라 64개 슬롯
/// 카운터로 분할되어 있어 스레드 수가 늘어도 경합이 커지지 않는다.
/// <para>
/// <b>동시에 실행되는 프로세스(인스턴스)마다 seed가 달라야 한다.</b> tick의 유일성은 한 프로세스 안에서만
/// 보장된다. 같은 seed를 쓰는 두 프로세스가 비슷한 시각에 시작하면 같은 tick을 발급할 수 있고,
/// 그러면 같은 userId의 추출이 같은 <c>(seed, nonce)</c>를 써서 keystream과 결과가 그대로 겹친다.
/// <c>resumeAfterTick</c>은 같은 seed의 <b>순차</b> 재시작만 막을 뿐 동시 실행은 막지 못한다.
/// </para>
/// </remarks>
// stackalloc 버퍼(블록 64B, nonce 12B)는 읽기 전에 항상 전부 덮어쓰므로 zero-init을 생략한다.
[SkipLocalsInit]
public static class AuditableRandom
{
	private const Int32 KeySize = 32;
	private const Int32 BlockSize = 64;
	private const Int32 NonceSize = 12;

	// tick의 기본 베이스로 프로세스 시작 시각(UTC)을 쓰고, 이후 증분은 고해상도 타임스탬프로 만든다.
	// 실제 증가는 슬롯 카운터 단위로 일어난다(GetUniqueExecutionTicks 참고).
	// 단, 재시작 간 tick 구간 분리는 보장되지 않는다. 추출이 몰리면 슬롯 카운터가 시각을 앞질러 달리므로
	// 시계가 정상이어도 재시작 후 tick이 이전 실행의 구간과 겹칠 수 있고, system clock이 뒤로 가도 마찬가지다.
	// 같은 seed를 재사용할 때의 재시작 간 유일성은 Initialize(seed, resumeAfterTick)로 보강해야 한다.
	private static readonly Int64 _tickBase = DateTime.UtcNow.Ticks;
	private static readonly Int64 _startTimestamp = Stopwatch.GetTimestamp();
	// 타임스탬프 1틱을 100ns 단위(DateTime.Ticks)로 환산하는 계수.
	private static readonly double _tickScale = 10_000_000.0 / Stopwatch.Frequency;
	// Stopwatch가 100ns 해상도(10MHz)면 환산이 항등이라 매 추출의 부동소수 곱을 건너뛴다.
	// (Windows의 QPC는 일반적으로 10MHz라 이 빠른 경로를 탄다.)
	private static readonly bool _tickScaleIsIdentity = Stopwatch.Frequency == HundredNanosecondFrequency;
	// Frequency가 10MHz의 정수배면(Linux의 nanosecond 타임스탬프가 1GHz라 여기 해당한다)
	// 나눗셈 한 번으로 오차 없이 환산된다. 항등(10MHz)일 때는 0이라 위 분기가 먼저 걸린다 —
	// 나눗수가 런타임 값이면 JIT이 접지 못해, 항등 분기보다 비싼 실제 나눗셈이 남기 때문이다.
	// 둘 다 아닌 드문 주파수만 부동소수 곱 경로로 떨어진다.
	private static readonly Int64 _tickDivisor = TickDivisorFor(Stopwatch.Frequency);
	// 100ns(DateTime.Ticks) 단위에 해당하는 타임스탬프 주파수.
	private const Int64 HundredNanosecondFrequency = 10_000_000L;
	// 빈 userId는 매번 계산하지 않도록 해시를 사전 계산해 둔다.
	private static readonly UInt64 _emptyUserIdHash = XxHash3.HashToUInt64(ReadOnlySpan<byte>.Empty);
	private static Int32 _initialized;
	// resumeAfterTick의 상한. 슬롯 바닥이 Int64 상단에 붙으면 GetUniqueExecutionTicks의
	// captured + SlotCount가 unchecked 오버플로로 음수가 되고, Math.Max가 시각 기준값을 고르면서
	// 예외 없이 바닥이 사라진다 — 재시작 간 유일성 보장이 조용히 무효화되고, 그 순간 슬롯 카운터도
	// 뒤로 물러나 "스레드 내 발급 순서 증가"가 깨진다.
	// 정상 경로는 이 상한에 닿지 않는다. tick은 프로세스 시작 시각(UtcNow.Ticks)에서 출발하고,
	// 카운터가 시각 기준값을 앞지르더라도 발급 1회당 SlotCount(64)씩만 오르기 때문이다 —
	// 2026년의 시작 시각(약 6.4e17)에서 상한(약 3.16e18)까지 가려면 한 슬롯에서만 4e16회를 발급해야 한다.
	// 따라서 상한을 넘는 입력은 손상된 값이며 Initialize에서 바로 실패시키는 편이 낫다.
	private static readonly Int64 MaxResumeTick = DateTime.MaxValue.Ticks;

	// tick 하위 SlotBits 비트는 발급 슬롯 번호로 예약한다. 슬롯마다 독립된 카운터를 두어
	// 스레드들이 하나의 전역 카운터를 두고 경합하지 않게 하는 것이 목적이다.
	// 저장 불변식: 슬롯 i의 카운터 값은 항상 (값 & SlotMask) == i를 만족한다.
	// 이 불변식 덕분에 서로 다른 슬롯이 낸 tick은 하위 비트부터 다르므로 절대 충돌하지 않고,
	// 같은 슬롯 안에서는 카운터가 단조 증가하므로 역시 충돌하지 않는다.
	// 대가는 시각 해상도다 — tick의 시각부가 SlotCount×100ns 단위로 절삭된다.
	// (역산 시각이 실제보다 늦어지는 쪽은 이 절삭이 아니라 카운터가 시각 기준값을 앞지르는 데서 온다.
	//  그쪽은 상한이 없으며, 슬롯 분할 이전의 전역 카운터 구조에도 있던 성질이다.)
	// 슬롯 수보다 많은 스레드가 동시에 돌면(스레드풀 스레드는 ID가 재활용된다) 일부 스레드가 슬롯을
	// 공유해 그 카운터에서 직렬화된다. 64슬롯이면 32스레드까지는 거의 선형으로 확장되므로
	// 설계상 감수하는 비용이지 결함이 아니다.
	private const Int32 SlotBits = 6;
	private const Int32 SlotCount = 1 << SlotBits;          // 64슬롯
	private const Int32 SlotMask = SlotCount - 1;
	// 64바이트 캐시라인 하나에 카운터 하나만 놓아, 이웃 슬롯끼리의 false sharing을 막는다.
	private const Int32 CellStride = 64 / sizeof(Int64);

	private static readonly Int64[] _tickCells = CreateTickCells();

	private static Int64[] CreateTickCells()
	{
		Int64[] cells = new Int64[SlotCount * CellStride];
		for (Int32 i = 0; i < SlotCount; i++)
			cells[i * CellStride] = i;   // 저장 불변식의 초기값
		return cells;
	}
	// 전역 seed의 키 워드(s4..s11)를 미리 Vector128로 변환해 둔다(매 블록의 LE 읽기 제거).
	// 키 재료는 이 두 벡터에만 보관한다(평문 seed 배열을 별도로 잔존시키지 않음).
	private static Vector128<UInt32> _keyVecLow;
	private static Vector128<UInt32> _keyVecHigh;
	// 키 벡터가 채워진 뒤 release로 공개되는 플래그. acquire로 읽은 스레드는 키 벡터도 본다.
	private static bool _seedRegistered;

	/// <summary>
	/// 리틀엔디안 플랫폼인지 검증한다. 키/논스 적재, 블록 출력 직렬화, userId의 UTF-16 해싱이 모두
	/// 리틀엔디안 메모리 표현에 의존하므로, 빅엔디안에서는 예외 없이 "다른" keystream이 나와
	/// 감사 재현(docs/AUDIT.md)이 조용히 깨진다. 그럴듯하지만 틀린 값을 내놓느니 타입 초기화에서 실패시킨다.
	/// </summary>
	/// <remarks>
	/// 정적 필드 이니셜라이저가 아니라 정적 생성자에 두었다. beforefieldinit이면 초기화가 정적 필드
	/// 첫 접근까지 지연될 수 있는데, 전역 seed를 쓰지 않는 경로(<c>GetBlockChaCha20(seed, ...)</c>)는
	/// 정적 필드를 건드리지 않아 검증이 누락될 수 있기 때문이다.
	/// </remarks>
	static AuditableRandom()
	{
		if (!BitConverter.IsLittleEndian)
		{
			throw new PlatformNotSupportedException(
				"AuditableRandom은 리틀엔디안 플랫폼에서만 동작합니다. " +
				"빅엔디안에서는 keystream이 감사 명세(docs/AUDIT.md)와 달라집니다.");
		}
	}

	/// <summary>
	/// ChaCha20 seed(32바이트)를 등록한다. 프로세스 수명 동안 한 번만 호출할 수 있다.
	/// </summary>
	/// <exception cref="ArgumentNullException">seed가 null인 경우</exception>
	/// <exception cref="ArgumentException">seed 길이가 32바이트가 아닌 경우</exception>
	/// <exception cref="InvalidOperationException">이미 초기화된 경우</exception>
	public static void Initialize(byte[] seed)
	{
		ArgumentNullException.ThrowIfNull(seed);
		Initialize(seed.AsSpan(), 0);
	}

	/// <inheritdoc cref="Initialize(ReadOnlySpan{byte}, Int64)"/>
	/// <exception cref="ArgumentNullException">seed가 null인 경우</exception>
	public static void Initialize(byte[] seed, Int64 resumeAfterTick)
	{
		ArgumentNullException.ThrowIfNull(seed);
		Initialize(seed.AsSpan(), resumeAfterTick);
	}

	/// <summary>
	/// ChaCha20 seed(32바이트)를 등록한다. 프로세스 수명 동안 한 번만 호출할 수 있다.
	/// </summary>
	/// <exception cref="ArgumentException">seed 길이가 32바이트가 아닌 경우</exception>
	/// <exception cref="InvalidOperationException">이미 초기화된 경우</exception>
	public static void Initialize(ReadOnlySpan<byte> seed) =>
		Initialize(seed, 0);

	/// <summary>
	/// ChaCha20 seed(32바이트)를 등록한다. 프로세스 수명 동안 한 번만 호출할 수 있다.
	/// </summary>
	/// <param name="seed">32바이트 seed</param>
	/// <param name="resumeAfterTick">
	/// 이전 실행에서 발급한 tick의 <b>최댓값</b>. 이후 발급되는 모든 tick이 이 값을 반드시 초과하도록 보장해,
	/// 같은 seed를 재사용하는 재시작 간에 (seed, nonce) 재사용을 방지한다.
	/// 효과를 보려면 호출자가 발급된 tick의 최댓값(Next/GetBlock/Fill/Shuffle의 out tick)을 내구성 있게
	/// 저장했다가 다음 시작 시 그 값을 넘겨야 한다. tick을 발급하는 모든 공개 경로에 out 오버로드가 있으므로,
	/// 그 오버로드만 쓰면 발급된 tick을 빠짐없이 관측할 수 있다. 멀티스레드로 추출한다면 마지막에 관측한 tick이 아니라
	/// 최댓값을 기록해야 한다 — tick의 대소는 같은 스레드 안에서만 발급 순서와 일치하므로
	/// 나중에 발급된 tick이 더 작을 수 있다.
	/// 0이면 system clock 기준만 사용하며 재시작 간 유일성은 보장되지 않는다. 추출이 몰리면(슬롯당 초당 약 15.6만 회 초과)
	/// tick이 시각을 앞지르므로, <b>시계가 정상이어도</b> 재시작 후 이전 실행의 tick과 결과가 그대로 반복될 수 있다.
	/// 비정상 종료로 최댓값을 저장하지 못한 경우도 보호되지 않는다(대책은 README "재시작 간 nonce 유일성 보장" 참조).
	/// 이 값은 같은 seed의 순차 재시작만 보호한다. 같은 seed로 <b>동시에</b> 도는 다른 프로세스와의 tick 겹침은
	/// 막지 못하므로, 동시에 실행되는 인스턴스에는 서로 다른 seed를 등록해야 한다.
	/// </param>
	/// <exception cref="ArgumentException">seed 길이가 32바이트가 아닌 경우</exception>
	/// <exception cref="ArgumentOutOfRangeException">
	/// resumeAfterTick이 음수이거나 <see cref="DateTime.MaxValue"/>의 Ticks를 초과하는 경우.
	/// 정상 발급 tick은 프로세스 시작 시각에서 출발해 발급 1회당 64씩만 오르므로 그 상한에 닿지 않는다.
	/// 초과 값은 손상된 기록으로 보고 거부한다.
	/// </exception>
	/// <exception cref="InvalidOperationException">이미 초기화된 경우</exception>
	public static void Initialize(ReadOnlySpan<byte> seed, Int64 resumeAfterTick)
	{
		ThrowIfInvalidSeedLength(seed);
		ArgumentOutOfRangeException.ThrowIfNegative(resumeAfterTick);
		ArgumentOutOfRangeException.ThrowIfGreaterThan(resumeAfterTick, MaxResumeTick);

		if (Interlocked.CompareExchange(ref _initialized, 1, 0) != 0)
			throw new InvalidOperationException("AuditableRandom은 이미 초기화되었습니다.");

		// 이후 발급되는 tick이 resumeAfterTick을 반드시 초과하도록 모든 슬롯의 바닥값을 끌어올린다.
		// 슬롯 i의 바닥은 (resumeAfterTick & ~SlotMask) | i — 저장 불변식을 지키면서 resumeAfterTick보다
		// 최대 SlotMask만큼만 작다. 다음 발급은 최소 바닥+SlotCount이므로 반드시 resumeAfterTick을 넘는다.
		// resumeAfterTick이 0이면 계산된 바닥이 CreateTickCells의 초기값 i와 같아 아무것도 끌어올리지
		// 않는다(Initialize(seed) 경로). 이 경우 바닥은 애초에 필요 없으므로 무해하다.
		// 64번의 쓰기를 모두 플래그 공개보다 먼저 수행한다. 발급 경로(GetUniqueExecutionTicks)는
		// ThrowIfNotReady가 _seedRegistered를 acquire로 읽은 뒤에만 도달하므로, 초기화 완료를 본
		// 스레드는 64개 카운터가 모두 끌어올려진 상태를 본다.
		for (Int32 i = 0; i < SlotCount; i++)
			InterlockedMax(ref _tickCells[i * CellStride], (resumeAfterTick & ~(Int64)SlotMask) | (UInt32)i);

		// seed에서 키 벡터만 뽑아 보관한다. 호출자가 이후 원본 버퍼를 변경해도 RNG에 영향이 없다.
		// 키 워드 벡터를 플래그 공개 전에 채워, 플래그를 본 스레드가 항상 키 벡터도 보도록 한다.
		_keyVecLow = Vector128.Create<byte>(seed[..16]).AsUInt32();
		_keyVecHigh = Vector128.Create<byte>(seed.Slice(16, 16)).AsUInt32();

		Volatile.Write(ref _seedRegistered, true);
	}

	/// <summary>
	/// <c>Initialize</c> 오버로드(<see cref="Initialize(byte[])"/>, <see cref="Initialize(byte[], Int64)"/>,
	/// <see cref="Initialize(ReadOnlySpan{byte})"/>, <see cref="Initialize(ReadOnlySpan{byte}, Int64)"/>) 중
	/// 하나가 성공해 seed가 등록되었는지 여부.
	/// 전역 seed 경로(NextInt32/NextDouble/Shuffle 등)는 등록 후에만 사용할 수 있다.
	/// 명시 seed 오버로드(<see cref="GetBlockChaCha20(byte[], string, Int64)"/> 등)는 이 값과 무관하게 동작한다.
	/// </summary>
	public static bool IsInitialized => Volatile.Read(ref _seedRegistered);

	/// <summary>빈 사용자로 <c>[0, maxExclusive)</c> 정수를 뽑는다.</summary>
	public static Int32 NextInt32(Int32 maxExclusive) =>
		NextInt32(string.Empty, maxExclusive);

	/// <summary>빈 사용자로 <c>[0, maxExclusive)</c> 정수를 뽑고 감사용 tick을 받는다.</summary>
	public static Int32 NextInt32(Int32 maxExclusive, out Int64 tick) =>
		NextInt32(string.Empty, maxExclusive, out tick);

	/// <summary>빈 사용자로 <c>[minInclusive, maxExclusive)</c> 정수를 뽑는다.</summary>
	public static Int32 NextInt32(Int32 minInclusive, Int32 maxExclusive) =>
		NextInt32(string.Empty, minInclusive, maxExclusive);

	/// <summary>빈 사용자로 <c>[minInclusive, maxExclusive)</c> 정수를 뽑고 감사용 tick을 받는다.</summary>
	public static Int32 NextInt32(Int32 minInclusive, Int32 maxExclusive, out Int64 tick) =>
		NextInt32(string.Empty, minInclusive, maxExclusive, out tick);

	/// <summary>userId에 바인딩해 <c>[0, maxExclusive)</c> 정수를 뽑는다.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static Int32 NextInt32(string userId, Int32 maxExclusive) =>
		NextInt32(userId, maxExclusive, out _);

	/// <summary>userId에 바인딩해 <c>[0, maxExclusive)</c> 정수를 뽑고 감사용 <paramref name="tick"/>을 받는다.</summary>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="maxExclusive"/>가 0 이하인 경우</exception>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static Int32 NextInt32(string userId, Int32 maxExclusive, out Int64 tick)
	{
		ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxExclusive);
		return (Int32)NextUInt32(userId, (UInt32)maxExclusive, out tick);
	}

	/// <summary>userId에 바인딩해 <c>[minInclusive, maxExclusive)</c> 정수를 뽑는다.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static Int32 NextInt32(string userId, Int32 minInclusive, Int32 maxExclusive) =>
		NextInt32(userId, minInclusive, maxExclusive, out _);

	/// <summary>userId에 바인딩해 <c>[minInclusive, maxExclusive)</c> 정수를 뽑고 감사용 <paramref name="tick"/>을 받는다.</summary>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="minInclusive"/>가 <paramref name="maxExclusive"/> 이상인 경우</exception>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static Int32 NextInt32(string userId, Int32 minInclusive, Int32 maxExclusive, out Int64 tick)
	{
		ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(minInclusive, maxExclusive);
		// Int64로 폭을 넓혀 (max - min), (min + value) 모두 오버플로 없이 계산한다.
		UInt32 range = (UInt32)((Int64)maxExclusive - minInclusive);
		UInt32 value = NextUInt32(userId, range, out tick);
		return (Int32)((Int64)minInclusive + value);
	}

	/// <summary>
	/// 빈 사용자로 전체 범위 <c>[Int32.MinValue, Int32.MaxValue]</c> 정수를 뽑는다.
	/// <para>
	/// <b>주의:</b> <see cref="Random.Next()"/>는 음수를 반환하지 않지만 이 메서드는 <b>음수를 반환한다</b>.
	/// <see cref="Random"/>에서 이식할 때는 컴파일 오류 없이 동작만 달라지므로,
	/// 음이 아닌 값이 필요하면 <see cref="NextInt32(Int32)"/>(예: <c>NextInt32(Int32.MaxValue)</c>)를 쓴다.
	/// </para>
	/// </summary>
	public static Int32 NextInt32() =>
		NextInt32(string.Empty, out _);

	/// <summary>빈 사용자로 전체 범위 <c>[Int32.MinValue, Int32.MaxValue]</c> 정수를 뽑고 감사용 tick을 받는다.</summary>
	public static Int32 NextInt32(out Int64 tick) =>
		NextInt32(string.Empty, out tick);

	/// <summary>userId에 바인딩해 전체 범위 <c>[Int32.MinValue, Int32.MaxValue]</c> 정수를 뽑는다.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static Int32 NextInt32(string userId) =>
		NextInt32(userId, out _);

	/// <summary>
	/// userId에 바인딩해 전체 범위 <c>[Int32.MinValue, Int32.MaxValue]</c> 정수를 뽑고 감사용 <paramref name="tick"/>을 받는다.
	/// 전 범위 <see cref="NextUInt32(string, out Int64)"/>의 비트 패턴을 부호 있는 정수로 그대로 재해석한다(2의 보수, 무편향).
	/// </summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static Int32 NextInt32(string userId, out Int64 tick) =>
		unchecked((Int32)NextUInt32(userId, out tick));

	/// <summary>
	/// 빈 사용자로 전체 범위 <c>[Int64.MinValue, Int64.MaxValue]</c> 64비트 정수를 뽑는다.
	/// <para>
	/// <b>주의:</b> <see cref="Random.NextInt64()"/>는 음수를 반환하지 않지만 이 메서드는 <b>음수를 반환한다</b>.
	/// <see cref="Random"/>에서 이식할 때는 컴파일 오류 없이 동작만 달라지므로,
	/// 음이 아닌 값이 필요하면 <see cref="NextInt64(Int64)"/>(예: <c>NextInt64(Int64.MaxValue)</c>)를 쓴다.
	/// </para>
	/// </summary>
	public static Int64 NextInt64() =>
		NextInt64(string.Empty, out _);

	/// <summary>빈 사용자로 전체 범위 <c>[Int64.MinValue, Int64.MaxValue]</c> 64비트 정수를 뽑고 감사용 tick을 받는다.</summary>
	public static Int64 NextInt64(out Int64 tick) =>
		NextInt64(string.Empty, out tick);

	/// <summary>userId에 바인딩해 전체 범위 <c>[Int64.MinValue, Int64.MaxValue]</c> 64비트 정수를 뽑는다.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static Int64 NextInt64(string userId) =>
		NextInt64(userId, out _);

	/// <summary>
	/// userId에 바인딩해 전체 범위 <c>[Int64.MinValue, Int64.MaxValue]</c> 64비트 정수를 뽑고 감사용 <paramref name="tick"/>을 받는다.
	/// 전 범위 <see cref="NextUInt64(string, out Int64)"/>의 비트 패턴을 부호 있는 정수로 그대로 재해석한다(2의 보수, 무편향).
	/// </summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static Int64 NextInt64(string userId, out Int64 tick) =>
		unchecked((Int64)NextUInt64(userId, out tick));

	/// <summary>빈 사용자로 <c>[0, maxExclusive)</c> 64비트 정수를 뽑는다.</summary>
	public static Int64 NextInt64(Int64 maxExclusive) =>
		NextInt64(string.Empty, maxExclusive);

	/// <summary>빈 사용자로 <c>[0, maxExclusive)</c> 64비트 정수를 뽑고 감사용 tick을 받는다.</summary>
	public static Int64 NextInt64(Int64 maxExclusive, out Int64 tick) =>
		NextInt64(string.Empty, maxExclusive, out tick);

	/// <summary>빈 사용자로 <c>[minInclusive, maxExclusive)</c> 64비트 정수를 뽑는다.</summary>
	public static Int64 NextInt64(Int64 minInclusive, Int64 maxExclusive) =>
		NextInt64(string.Empty, minInclusive, maxExclusive);

	/// <summary>빈 사용자로 <c>[minInclusive, maxExclusive)</c> 64비트 정수를 뽑고 감사용 tick을 받는다.</summary>
	public static Int64 NextInt64(Int64 minInclusive, Int64 maxExclusive, out Int64 tick) =>
		NextInt64(string.Empty, minInclusive, maxExclusive, out tick);

	/// <summary>userId에 바인딩해 <c>[0, maxExclusive)</c> 64비트 정수를 뽑는다.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static Int64 NextInt64(string userId, Int64 maxExclusive) =>
		NextInt64(userId, maxExclusive, out _);

	/// <summary>userId에 바인딩해 <c>[0, maxExclusive)</c> 64비트 정수를 뽑고 감사용 <paramref name="tick"/>을 받는다.</summary>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="maxExclusive"/>가 0 이하인 경우</exception>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static Int64 NextInt64(string userId, Int64 maxExclusive, out Int64 tick)
	{
		ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxExclusive);
		return (Int64)NextUInt64(userId, (UInt64)maxExclusive, out tick);
	}

	/// <summary>userId에 바인딩해 <c>[minInclusive, maxExclusive)</c> 64비트 정수를 뽑는다.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static Int64 NextInt64(string userId, Int64 minInclusive, Int64 maxExclusive) =>
		NextInt64(userId, minInclusive, maxExclusive, out _);

	/// <summary>userId에 바인딩해 <c>[minInclusive, maxExclusive)</c> 64비트 정수를 뽑고 감사용 <paramref name="tick"/>을 받는다.</summary>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="minInclusive"/>가 <paramref name="maxExclusive"/> 이상인 경우</exception>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static Int64 NextInt64(string userId, Int64 minInclusive, Int64 maxExclusive, out Int64 tick)
	{
		ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(minInclusive, maxExclusive);
		// 차이가 Int64 범위를 넘어도(2^64-1까지) 2의 보수 연산으로 정확한 폭을 얻는다.
		UInt64 range = unchecked((UInt64)(maxExclusive - minInclusive));
		UInt64 value = NextUInt64(userId, range, out tick);
		return unchecked(minInclusive + (Int64)value);
	}

	/// <summary>빈 사용자로 전체 범위 <c>[0, 2^32-1]</c> 부호 없는 정수를 뽑는다.</summary>
	public static UInt32 NextUInt32() =>
		NextUInt32(string.Empty, out _);

	/// <summary>빈 사용자로 전체 범위 <c>[0, 2^32-1]</c> 부호 없는 정수를 뽑고 감사용 tick을 받는다.</summary>
	public static UInt32 NextUInt32(out Int64 tick) =>
		NextUInt32(string.Empty, out tick);

	/// <summary>userId에 바인딩해 전체 범위 <c>[0, 2^32-1]</c> 부호 없는 정수를 뽑는다.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static UInt32 NextUInt32(string userId) =>
		NextUInt32(userId, out _);

	/// <summary>
	/// userId에 바인딩해 전체 범위 <c>[0, 2^32-1]</c> 부호 없는 정수를 뽑고 감사용 <paramref name="tick"/>을 받는다.
	/// 범위가 2^32 전체라 거부표본추출 없이 한 블록의 앞 4바이트를 big-endian으로 읽어 그대로 반환한다.
	/// </summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static UInt32 NextUInt32(string userId, out Int64 tick)
	{
		ThrowIfNotReady(userId);
		Span<byte> block = stackalloc byte[BlockSize];
		tick = GetUniqueExecutionTicks();
		FillBlock(userId, tick, block);
		return BinaryPrimitives.ReadUInt32BigEndian(block[..4]);
	}

	/// <summary>빈 사용자로 <c>[0, maxExclusive)</c> 부호 없는 정수를 뽑는다.</summary>
	public static UInt32 NextUInt32(UInt32 maxExclusive) =>
		NextUInt32(string.Empty, maxExclusive, out _);

	/// <summary>빈 사용자로 <c>[0, maxExclusive)</c> 부호 없는 정수를 뽑고 감사용 tick을 받는다.</summary>
	public static UInt32 NextUInt32(UInt32 maxExclusive, out Int64 tick) =>
		NextUInt32(string.Empty, maxExclusive, out tick);

	/// <summary>빈 사용자로 <c>[minInclusive, maxExclusive)</c> 부호 없는 정수를 뽑는다.</summary>
	public static UInt32 NextUInt32(UInt32 minInclusive, UInt32 maxExclusive) =>
		NextUInt32(string.Empty, minInclusive, maxExclusive, out _);

	/// <summary>빈 사용자로 <c>[minInclusive, maxExclusive)</c> 부호 없는 정수를 뽑고 감사용 tick을 받는다.</summary>
	public static UInt32 NextUInt32(UInt32 minInclusive, UInt32 maxExclusive, out Int64 tick) =>
		NextUInt32(string.Empty, minInclusive, maxExclusive, out tick);

	/// <summary>userId에 바인딩해 <c>[0, maxExclusive)</c> 부호 없는 정수를 뽑는다.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static UInt32 NextUInt32(string userId, UInt32 maxExclusive) =>
		NextUInt32(userId, maxExclusive, out _);

	/// <summary>
	/// userId에 바인딩해 <c>[0, maxExclusive)</c> 부호 없는 정수를 모듈로 편향 없이 뽑고 감사용 <paramref name="tick"/>을 받는다.
	/// 블록을 앞에서부터 4바이트 big-endian 워드로 읽어 Lemire multiply-shift 거부표본추출을 적용하며,
	/// 한 블록의 모든 워드가 거부되면 새 블록(새 틱)으로 재시도한다.
	/// </summary>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="maxExclusive"/>가 0인 경우</exception>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static UInt32 NextUInt32(string userId, UInt32 maxExclusive, out Int64 tick)
	{
		ArgumentOutOfRangeException.ThrowIfZero(maxExclusive);
		ThrowIfNotReady(userId);
		Span<byte> block = stackalloc byte[BlockSize];
		while (true)
		{
			tick = GetUniqueExecutionTicks();
			FillBlock(userId, tick, block);
			if (TryReduceBlock(block, maxExclusive, out UInt32 value))
				return value;
		}
	}

	/// <summary>userId에 바인딩해 <c>[minInclusive, maxExclusive)</c> 부호 없는 정수를 뽑는다.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static UInt32 NextUInt32(string userId, UInt32 minInclusive, UInt32 maxExclusive) =>
		NextUInt32(userId, minInclusive, maxExclusive, out _);

	/// <summary>userId에 바인딩해 <c>[minInclusive, maxExclusive)</c> 부호 없는 정수를 뽑고 감사용 <paramref name="tick"/>을 받는다.</summary>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="minInclusive"/>가 <paramref name="maxExclusive"/> 이상인 경우</exception>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static UInt32 NextUInt32(string userId, UInt32 minInclusive, UInt32 maxExclusive, out Int64 tick)
	{
		ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(minInclusive, maxExclusive);
		// max > min이 보장되어 폭은 [1, 2^32-1]; min + value는 max-1을 넘지 않아 오버플로가 없다.
		UInt32 range = maxExclusive - minInclusive;
		UInt32 value = NextUInt32(userId, range, out tick);
		return minInclusive + value;
	}

	/// <summary>빈 사용자로 전체 범위 <c>[0, 2^64-1]</c> 부호 없는 64비트 정수를 뽑는다.</summary>
	public static UInt64 NextUInt64() =>
		NextUInt64(string.Empty, out _);

	/// <summary>빈 사용자로 전체 범위 <c>[0, 2^64-1]</c> 부호 없는 64비트 정수를 뽑고 감사용 tick을 받는다.</summary>
	public static UInt64 NextUInt64(out Int64 tick) =>
		NextUInt64(string.Empty, out tick);

	/// <summary>userId에 바인딩해 전체 범위 <c>[0, 2^64-1]</c> 부호 없는 64비트 정수를 뽑는다.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static UInt64 NextUInt64(string userId) =>
		NextUInt64(userId, out _);

	/// <summary>
	/// userId에 바인딩해 전체 범위 <c>[0, 2^64-1]</c> 부호 없는 64비트 정수를 뽑고 감사용 <paramref name="tick"/>을 받는다.
	/// 범위가 2^64 전체라 거부표본추출 없이 한 블록의 앞 8바이트를 big-endian으로 읽어 그대로 반환한다.
	/// </summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static UInt64 NextUInt64(string userId, out Int64 tick)
	{
		ThrowIfNotReady(userId);
		Span<byte> block = stackalloc byte[BlockSize];
		tick = GetUniqueExecutionTicks();
		FillBlock(userId, tick, block);
		return BinaryPrimitives.ReadUInt64BigEndian(block[..8]);
	}

	/// <summary>빈 사용자로 <c>[0, maxExclusive)</c> 부호 없는 64비트 정수를 뽑는다.</summary>
	public static UInt64 NextUInt64(UInt64 maxExclusive) =>
		NextUInt64(string.Empty, maxExclusive, out _);

	/// <summary>빈 사용자로 <c>[0, maxExclusive)</c> 부호 없는 64비트 정수를 뽑고 감사용 tick을 받는다.</summary>
	public static UInt64 NextUInt64(UInt64 maxExclusive, out Int64 tick) =>
		NextUInt64(string.Empty, maxExclusive, out tick);

	/// <summary>빈 사용자로 <c>[minInclusive, maxExclusive)</c> 부호 없는 64비트 정수를 뽑는다.</summary>
	public static UInt64 NextUInt64(UInt64 minInclusive, UInt64 maxExclusive) =>
		NextUInt64(string.Empty, minInclusive, maxExclusive, out _);

	/// <summary>빈 사용자로 <c>[minInclusive, maxExclusive)</c> 부호 없는 64비트 정수를 뽑고 감사용 tick을 받는다.</summary>
	public static UInt64 NextUInt64(UInt64 minInclusive, UInt64 maxExclusive, out Int64 tick) =>
		NextUInt64(string.Empty, minInclusive, maxExclusive, out tick);

	/// <summary>userId에 바인딩해 <c>[0, maxExclusive)</c> 부호 없는 64비트 정수를 뽑는다.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static UInt64 NextUInt64(string userId, UInt64 maxExclusive) =>
		NextUInt64(userId, maxExclusive, out _);

	/// <summary>
	/// userId에 바인딩해 <c>[0, maxExclusive)</c> 부호 없는 64비트 정수를 모듈로 편향 없이 뽑고 감사용 <paramref name="tick"/>을 받는다.
	/// 블록을 앞에서부터 8바이트 big-endian 워드로 읽어 Lemire multiply-shift 거부표본추출을 적용하며,
	/// 한 블록의 모든 워드가 거부되면 새 블록(새 틱)으로 재시도한다.
	/// </summary>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="maxExclusive"/>가 0인 경우</exception>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static UInt64 NextUInt64(string userId, UInt64 maxExclusive, out Int64 tick)
	{
		ArgumentOutOfRangeException.ThrowIfZero(maxExclusive);
		ThrowIfNotReady(userId);
		Span<byte> block = stackalloc byte[BlockSize];
		while (true)
		{
			tick = GetUniqueExecutionTicks();
			FillBlock(userId, tick, block);
			if (TryReduceBlock(block, maxExclusive, out UInt64 value))
				return value;
		}
	}

	/// <summary>userId에 바인딩해 <c>[minInclusive, maxExclusive)</c> 부호 없는 64비트 정수를 뽑는다.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static UInt64 NextUInt64(string userId, UInt64 minInclusive, UInt64 maxExclusive) =>
		NextUInt64(userId, minInclusive, maxExclusive, out _);

	/// <summary>userId에 바인딩해 <c>[minInclusive, maxExclusive)</c> 부호 없는 64비트 정수를 뽑고 감사용 <paramref name="tick"/>을 받는다.</summary>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="minInclusive"/>가 <paramref name="maxExclusive"/> 이상인 경우</exception>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static UInt64 NextUInt64(string userId, UInt64 minInclusive, UInt64 maxExclusive, out Int64 tick)
	{
		ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(minInclusive, maxExclusive);
		// max > min이 보장되어 폭은 [1, 2^64-1]; min + value는 max-1을 넘지 않아 오버플로가 없다.
		UInt64 range = maxExclusive - minInclusive;
		UInt64 value = NextUInt64(userId, range, out tick);
		return minInclusive + value;
	}

	/// <summary>빈 사용자로 <c>[0, 1)</c> 배정밀도 실수를 뽑는다.</summary>
	public static double NextDouble() =>
		NextDouble(string.Empty, out _);

	/// <summary>빈 사용자로 <c>[0, 1)</c> 배정밀도 실수를 뽑고 감사용 tick을 받는다.</summary>
	public static double NextDouble(out Int64 tick) =>
		NextDouble(string.Empty, out tick);

	/// <summary>userId에 바인딩해 <c>[0, 1)</c> 배정밀도 실수를 뽑는다.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static double NextDouble(string userId) =>
		NextDouble(userId, out _);

	/// <summary>userId에 바인딩해 <c>[0, 1)</c> 배정밀도 실수(53비트 해상도)를 뽑고 감사용 <paramref name="tick"/>을 받는다.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static double NextDouble(string userId, out Int64 tick)
	{
		ThrowIfNotReady(userId);
		Span<byte> block = stackalloc byte[BlockSize];
		tick = GetUniqueExecutionTicks();
		FillBlock(userId, tick, block);
		return DoubleFromBlock(block);
	}

	/// <summary>빈 사용자로 <c>[0, 1)</c> 단정밀도 실수를 뽑는다.</summary>
	public static float NextSingle() =>
		NextSingle(string.Empty, out _);

	/// <summary>빈 사용자로 <c>[0, 1)</c> 단정밀도 실수를 뽑고 감사용 tick을 받는다.</summary>
	public static float NextSingle(out Int64 tick) =>
		NextSingle(string.Empty, out tick);

	/// <summary>userId에 바인딩해 <c>[0, 1)</c> 단정밀도 실수를 뽑는다.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static float NextSingle(string userId) =>
		NextSingle(userId, out _);

	/// <summary>
	/// userId에 바인딩해 <c>[0, 1)</c> 단정밀도 실수(24비트 해상도)를 뽑고 감사용 <paramref name="tick"/>을 받는다.
	/// </summary>
	/// <remarks>
	/// 24비트는 <see cref="float"/>이 반올림 없이 담을 수 있는 최대 폭이다(유효자릿수 24 = 저장 23 + 암묵적 1).
	/// <c>raw >> 8</c>은 <c>[0, 2²⁴)</c> 정수라 float으로 정확히 변환되고, <c>2⁻²⁴</c>은 2의 거듭제곱이라
	/// 곱셈이 지수만 바꾼다. 따라서 전 과정에 반올림이 없고 IEEE 754 플랫폼에서 비트 단위로 동일하다.
	/// 최댓값도 <c>1 − 2⁻²⁴</c>로 정확히 표현되어 <c>[0, 1)</c> 반개구간이 깨지지 않는다.
	/// <para>
	/// 25비트(<c>raw >> 7</c>)부터는 2²⁴를 넘는 홀수가 표현 불가라 정수→float 변환에서 반올림이 일어나고
	/// 분포가 균등하지 않게 된다. 즉 24가 안전한 상한이며, 이보다 줄이면(예: 23비트)
	/// 편향은 없지만 도달 가능한 float의 절반을 버리게 된다.
	/// </para>
	/// <para>
	/// <see cref="NextDouble(string, out Int64)"/>가 double의 전 정밀도(53비트)를 쓰는 것과 같은 원칙이다.
	/// 유도식은 <c>docs/AUDIT.md</c>가 고정한 재현 명세의 일부이므로 바꾸면 감사 재현이 깨진다.
	/// </para>
	/// </remarks>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static float NextSingle(string userId, out Int64 tick)
	{
		ThrowIfNotReady(userId);
		Span<byte> block = stackalloc byte[BlockSize];
		tick = GetUniqueExecutionTicks();
		FillBlock(userId, tick, block);
		return SingleFromBlock(block);
	}

	/// <summary>빈 사용자로 확률 <c>numerator/denominator</c>로 명중(당첨) 여부를 뽑는다.</summary>
	public static bool Hits(Int32 numerator, Int32 denominator) =>
		Hits(string.Empty, numerator, denominator, out _);

	/// <summary>빈 사용자로 확률 <c>numerator/denominator</c>로 명중(당첨) 여부를 뽑고 감사용 tick을 받는다.</summary>
	public static bool Hits(Int32 numerator, Int32 denominator, out Int64 tick) =>
		Hits(string.Empty, numerator, denominator, out tick);

	/// <summary>userId에 바인딩해 확률 <c>numerator/denominator</c>로 명중(당첨) 여부를 뽑는다.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static bool Hits(string userId, Int32 numerator, Int32 denominator) =>
		Hits(userId, numerator, denominator, out _);

	/// <summary>
	/// userId에 바인딩해 확률 <c>numerator/denominator</c>로 명중(당첨) 여부를 뽑고 감사용 <paramref name="tick"/>을 받는다.
	/// <c>NextInt32(denominator) &lt; numerator</c>로 판정하므로 명중 확률은 정확히 numerator/denominator이다.
	/// numerator가 0이면 절대 명중하지 않고, numerator가 denominator와 같으면 항상 명중하며, 두 경계 모두 tick은 발급된다.
	/// </summary>
	/// <exception cref="ArgumentOutOfRangeException">
	/// <paramref name="denominator"/>가 0 이하, <paramref name="numerator"/>가 음수,
	/// 또는 <paramref name="numerator"/>가 <paramref name="denominator"/>를 초과하는 경우
	/// </exception>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static bool Hits(string userId, Int32 numerator, Int32 denominator, out Int64 tick)
	{
		ArgumentOutOfRangeException.ThrowIfNegativeOrZero(denominator);
		ArgumentOutOfRangeException.ThrowIfNegative(numerator);
		ArgumentOutOfRangeException.ThrowIfGreaterThan(numerator, denominator);
		// [0, denominator)에서 0..numerator-1이 명중 → 정확히 numerator/denominator.
		// numerator==0이면 항상 거짓, numerator==denominator이면 항상 참으로 경계가 정확하다.
		return NextInt32(userId, denominator, out tick) < numerator;
	}

	/// <summary>빈 사용자로 확률 <paramref name="probability"/>(<c>[0, 1]</c>)로 명중(당첨) 여부를 뽑는다.</summary>
	public static bool Hits(double probability) =>
		Hits(string.Empty, probability, out _);

	/// <summary>빈 사용자로 확률 <paramref name="probability"/>(<c>[0, 1]</c>)로 명중(당첨) 여부를 뽑고 감사용 tick을 받는다.</summary>
	public static bool Hits(double probability, out Int64 tick) =>
		Hits(string.Empty, probability, out tick);

	/// <summary>userId에 바인딩해 확률 <paramref name="probability"/>(<c>[0, 1]</c>)로 명중(당첨) 여부를 뽑는다.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static bool Hits(string userId, double probability) =>
		Hits(userId, probability, out _);

	/// <summary>
	/// userId에 바인딩해 확률 <paramref name="probability"/>(<c>[0, 1]</c>)로 명중(당첨) 여부를 뽑고 감사용 <paramref name="tick"/>을 받는다.
	/// <c><see cref="NextDouble(string, out Int64)"/> &lt; probability</c>로 판정하므로 명중 확률은 probability에 수렴한다.
	/// probability가 0.0이면 절대 명중하지 않고, 1.0이면 항상 명중하며, 두 경계 모두 tick은 발급된다.
	/// 0.3 같은 값은 이진 부동소수로 정확히 표현되지 않아 확률이 미세하게 어긋날 수 있다. 정확한 유리수 확률이 필요하면
	/// <see cref="Hits(string, Int32, Int32, out Int64)"/>(numerator/denominator) 오버로드를 쓴다.
	/// </summary>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="probability"/>가 NaN이거나 <c>[0, 1]</c> 범위를 벗어난 경우</exception>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static bool Hits(string userId, double probability, out Int64 tick)
	{
		// 한 번의 범위 비교로 NaN(모든 비교가 거짓)·음수·1 초과를 함께 거부한다.
		// ThrowIfNegative는 IsNegative 기반이라 -0.0을 거부하지만, -0.0은 0.0과 같으므로 수용한다.
		if (!(probability >= 0.0 && probability <= 1.0))
		{
			throw new ArgumentOutOfRangeException(nameof(probability), probability,
				"확률은 [0, 1] 범위여야 하며 NaN일 수 없다.");
		}
		// NextDouble은 [0, 1)이므로 probability==0.0이면 항상 거짓, probability==1.0이면 항상 참으로 경계가 정확하다.
		return NextDouble(userId, out tick) < probability;
	}

	/// <summary>빈 사용자로 셔플한다. <see cref="Shuffle{T}(string, IList{T}, out Int64)"/> 참조.</summary>
	public static void Shuffle<T>(IList<T> list) =>
		Shuffle(string.Empty, list, out _);

	/// <summary>빈 사용자로 셔플하고 감사용 tick을 받는다. <see cref="Shuffle{T}(string, IList{T}, out Int64)"/> 참조.</summary>
	public static void Shuffle<T>(IList<T> list, out Int64 tick) =>
		Shuffle(string.Empty, list, out tick);

	/// <summary>빈 사용자로 셔플한다. <see cref="Shuffle{T}(string, Span{T}, out Int64)"/> 참조.</summary>
	public static void Shuffle<T>(Span<T> span) =>
		Shuffle(string.Empty, span, out _);

	/// <summary>빈 사용자로 셔플하고 감사용 tick을 받는다. <see cref="Shuffle{T}(string, Span{T}, out Int64)"/> 참조.</summary>
	public static void Shuffle<T>(Span<T> span, out Int64 tick) =>
		Shuffle(string.Empty, span, out tick);

	/// <summary>빈 사용자로 셔플한다. <see cref="Shuffle{T}(string, T[], out Int64)"/> 참조.</summary>
	public static void Shuffle<T>(T[] array) =>
		Shuffle(string.Empty, array, out _);

	/// <summary>빈 사용자로 셔플하고 감사용 tick을 받는다. <see cref="Shuffle{T}(string, T[], out Int64)"/> 참조.</summary>
	public static void Shuffle<T>(T[] array, out Int64 tick) =>
		Shuffle(string.Empty, array, out tick);

	/// <summary>userId에 바인딩해 셔플한다. <see cref="Shuffle{T}(string, IList{T}, out Int64)"/> 참조.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static void Shuffle<T>(string userId, IList<T> list) =>
		Shuffle(userId, list, out _);

	/// <summary>
	/// userId에 바인딩한 keystream으로 수행하는 Fisher-Yates 셔플. 감사용 <paramref name="tick"/>을 받는다.
	/// 셔플 전체가 <b>tick 하나</b>에서 유도되므로 <c>(seed, userId, tick, 원소 수)</c>만으로 순열을 재현할 수 있다
	/// (<c>docs/AUDIT.md</c> §4). 재현에는 <see cref="Shuffle{T}(string, Int64, IList{T})"/>를 쓴다.
	/// </summary>
	/// <remarks>
	/// 한 ChaCha20 블록(16워드)을 여러 스왑에 재사용하고, 블록이 소진되면 <see cref="Fill(string, Span{byte}, out Int64)"/>와
	/// 같은 방식으로 counter만 1씩 증가시킨다(tick은 그대로). 따라서 원소 수와 무관하게 tick은 정확히 하나만 소비된다.
	/// <para>
	/// 인자 검증(null)은 원소 수와 무관하게 즉시 수행하지만, 초기화 검사와 tick 발급은 RNG를 실제로 쓸 때만 한다.
	/// 따라서 원소가 1개 이하면 스왑이 없어 <c>Initialize()</c> 없이도 성공하며(no-op은 no-op으로 유지),
	/// 이때 <paramref name="tick"/>은 발급되지 않았다는 뜻으로 <c>0</c>이 된다(발급된 tick은 항상 양수다).
	/// </para>
	/// </remarks>
	/// <param name="userId">결과를 바인딩할 사용자 식별 문자열(빈 문자열이면 빈 사용자)</param>
	/// <param name="list">제자리에서 셔플할 대상</param>
	/// <param name="tick">셔플 전체에 사용된 고유 틱 — Audit Log 저장용. 스왑이 없었으면 <c>0</c></param>
	/// <exception cref="ArgumentNullException"><paramref name="userId"/> 또는 <paramref name="list"/>가 null인 경우</exception>
	/// <exception cref="InvalidOperationException">스왑이 필요한데 Initialize()가 호출되지 않은 경우</exception>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	/// <exception cref="NotSupportedException">
	/// 스왑이 필요한데 <paramref name="list"/>가 쓰기를 지원하지 않는 경우(예: ReadOnlyCollection). tick을 발급하기 전에 던진다.
	/// </exception>
	public static void Shuffle<T>(string userId, IList<T> list, out Int64 tick)
	{
		// 원소가 1개 이하라 스왑이 없어도 잘못된 인자는 일관되게 즉시 거부한다.
		ThrowIfInvalidUserId(userId);
		ArgumentNullException.ThrowIfNull(list);

		if (TryGetSpan(list, out Span<T> span))
		{
			Shuffle(userId, span, out tick);
			return;
		}

		if (list.Count <= 1)
		{
			tick = 0;   // 발급하지 않았음을 나타낸다.
			return;
		}

		ThrowIfNotInitialized();
		// 읽기 전용 컬렉션(ReadOnlyCollection, ImmutableArray 등)은 첫 스왑의 쓰기에서 NotSupportedException을
		// 던지는데, 그때는 이미 tick을 소비한 뒤다. 값이 바뀌지 않는 자기 대입으로 tick 발급 전에 실패시킨다.
		// (ObservableCollection 등 변경 알림을 내는 컬렉션은 Replace 알림을 한 번 더 받는다. 셔플 자체가 쓰기를
		//  여러 번 하므로 관찰 가능한 차이는 그뿐이다.)
		// IsReadOnly로는 판별할 수 없다 — 배열과 ArraySegment<T>도 (크기가 고정이라) true를 돌려주지만 쓰기는 된다.
		list[0] = list[0];
		tick = GetUniqueExecutionTicks();
		ShuffleCore(_keyVecLow, _keyVecHigh, userId, tick, list);
	}

	/// <summary>userId에 바인딩해 셔플한다. <see cref="Shuffle{T}(string, Span{T}, out Int64)"/> 참조.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static void Shuffle<T>(string userId, Span<T> span) =>
		Shuffle(userId, span, out _);

	/// <summary>
	/// <see cref="Shuffle{T}(string, IList{T}, out Int64)"/>의 Span 오버로드. 인터페이스 가상 호출이 없어 더 빠르며,
	/// 배열·List(<see cref="System.Runtime.InteropServices.CollectionsMarshal.AsSpan{T}(List{T})"/>) 등에 직접 적용할 수 있다.
	/// </summary>
	/// <inheritdoc cref="Shuffle{T}(string, IList{T}, out Int64)" path="/remarks"/>
	/// <param name="userId">결과를 바인딩할 사용자 식별 문자열(빈 문자열이면 빈 사용자)</param>
	/// <param name="span">제자리에서 셔플할 대상</param>
	/// <param name="tick">셔플 전체에 사용된 고유 틱 — Audit Log 저장용. 스왑이 없었으면 <c>0</c></param>
	/// <exception cref="ArgumentNullException"><paramref name="userId"/>가 null인 경우</exception>
	/// <exception cref="InvalidOperationException">스왑이 필요한데 Initialize()가 호출되지 않은 경우</exception>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static void Shuffle<T>(string userId, Span<T> span, out Int64 tick)
	{
		// 원소가 1개 이하라 스왑이 없어도 잘못된 userId는 일관되게 즉시 거부한다.
		ThrowIfInvalidUserId(userId);
		if (span.Length <= 1)
		{
			tick = 0;
			return;
		}

		ThrowIfNotInitialized();
		tick = GetUniqueExecutionTicks();
		ShuffleCore(_keyVecLow, _keyVecHigh, userId, tick, span);
	}

	/// <summary>userId에 바인딩해 셔플한다. <see cref="Shuffle{T}(string, T[], out Int64)"/> 참조.</summary>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static void Shuffle<T>(string userId, T[] array) =>
		Shuffle(userId, array, out _);

	/// <summary>
	/// <see cref="Shuffle{T}(string, Span{T}, out Int64)"/>의 배열 오버로드. 배열 인자가 IList/Span 오버로드 사이에서
	/// 모호해지지 않도록 명시적으로 제공하며, null을 거부한다.
	/// </summary>
	/// <inheritdoc cref="Shuffle{T}(string, IList{T}, out Int64)" path="/remarks"/>
	/// <param name="userId">결과를 바인딩할 사용자 식별 문자열(빈 문자열이면 빈 사용자)</param>
	/// <param name="array">제자리에서 셔플할 대상</param>
	/// <param name="tick">셔플 전체에 사용된 고유 틱 — Audit Log 저장용. 스왑이 없었으면 <c>0</c></param>
	/// <exception cref="ArgumentNullException"><paramref name="userId"/> 또는 <paramref name="array"/>가 null인 경우</exception>
	/// <exception cref="InvalidOperationException">스왑이 필요한데 Initialize()가 호출되지 않은 경우</exception>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static void Shuffle<T>(string userId, T[] array, out Int64 tick)
	{
		ArgumentNullException.ThrowIfNull(array);
		// 공변 배열(예: T=object에 string[])은 Span으로 만들 수 없으므로 IList 경로가 분기를 맡는다.
		Shuffle(userId, (IList<T>)array, out tick);
	}

	/// <summary>
	/// 저장된 (tick, userId)로 셔플을 결정론적으로 재현한다(Audit 재현용).
	/// 생성 당시와 동일한 seed가 등록되어 있고, 원소가 생성 당시와 같은 순서로 들어 있어야 같은 결과가 나온다.
	/// </summary>
	/// <remarks>
	/// <b>재현 전용이다.</b> 여기에 넘기는 <paramref name="tick"/>은 라이브러리가 발급해 감사 로그에 저장해 둔 값이어야 한다.
	/// 호출자가 임의로 정한 tick을 넘겨 새 셔플을 만드는 용도로 쓰면 nonce 유일성이 깨져
	/// 같은 <c>(seed, nonce)</c>로 keystream이 재사용될 수 있다.
	/// 새 셔플이 필요하면 tick을 <b>반환하는</b> 오버로드(<see cref="Shuffle{T}(string, IList{T}, out Int64)"/>)를 쓴다.
	/// </remarks>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 UniqueExecutionTick 값</param>
	/// <param name="list">생성 당시와 같은 순서로 원소를 담은 컬렉션(제자리에서 셔플된다)</param>
	/// <exception cref="ArgumentNullException"><paramref name="userId"/> 또는 <paramref name="list"/>가 null인 경우</exception>
	/// <exception cref="ArgumentOutOfRangeException">tick이 음수인 경우(생성 경로는 음수 tick을 발급하지 않으므로 손상된 감사 로그)</exception>
	/// <exception cref="InvalidOperationException">스왑이 필요한데 Initialize()가 호출되지 않은 경우</exception>
	public static void Shuffle<T>(string userId, Int64 tick, IList<T> list)
	{
		ArgumentNullException.ThrowIfNull(userId);
		ArgumentNullException.ThrowIfNull(list);
		ArgumentOutOfRangeException.ThrowIfNegative(tick);

		if (TryGetSpan(list, out Span<T> span))
		{
			Shuffle(userId, tick, span);
			return;
		}

		if (list.Count <= 1)
			return;

		ThrowIfNotInitialized();
		ShuffleCore(_keyVecLow, _keyVecHigh, userId, tick, list);
	}

	/// <summary>저장된 (tick, userId)로 셔플을 재현한다. <see cref="Shuffle{T}(string, Int64, IList{T})"/> 참조.</summary>
	/// <inheritdoc cref="Shuffle{T}(string, Int64, IList{T})" path="/remarks"/>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 UniqueExecutionTick 값</param>
	/// <param name="span">생성 당시와 같은 순서로 원소를 담은 스팬(제자리에서 셔플된다)</param>
	/// <exception cref="ArgumentNullException"><paramref name="userId"/>가 null인 경우</exception>
	/// <exception cref="ArgumentOutOfRangeException">tick이 음수인 경우</exception>
	/// <exception cref="InvalidOperationException">스왑이 필요한데 Initialize()가 호출되지 않은 경우</exception>
	public static void Shuffle<T>(string userId, Int64 tick, Span<T> span)
	{
		ArgumentNullException.ThrowIfNull(userId);
		ArgumentOutOfRangeException.ThrowIfNegative(tick);
		if (span.Length <= 1)
			return;

		ThrowIfNotInitialized();
		ShuffleCore(_keyVecLow, _keyVecHigh, userId, tick, span);
	}

	/// <summary>저장된 (tick, userId)로 셔플을 재현한다. <see cref="Shuffle{T}(string, Int64, IList{T})"/> 참조.</summary>
	/// <inheritdoc cref="Shuffle{T}(string, Int64, IList{T})" path="/remarks"/>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 UniqueExecutionTick 값</param>
	/// <param name="array">생성 당시와 같은 순서로 원소를 담은 배열(제자리에서 셔플된다)</param>
	/// <exception cref="ArgumentNullException"><paramref name="userId"/> 또는 <paramref name="array"/>가 null인 경우</exception>
	/// <exception cref="ArgumentOutOfRangeException">tick이 음수인 경우</exception>
	/// <exception cref="InvalidOperationException">스왑이 필요한데 Initialize()가 호출되지 않은 경우</exception>
	public static void Shuffle<T>(string userId, Int64 tick, T[] array)
	{
		ArgumentNullException.ThrowIfNull(array);
		Shuffle(userId, tick, (IList<T>)array);
	}

	/// <summary>
	/// 명시한 seed로 셔플을 결정론적으로 재현한다(과거 시드 재현용).
	/// 전역 상태와 무관하게 동작하므로 Initialize() 없이도 호출할 수 있다.
	/// </summary>
	/// <inheritdoc cref="Shuffle{T}(string, Int64, IList{T})" path="/remarks"/>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 UniqueExecutionTick 값</param>
	/// <param name="list">생성 당시와 같은 순서로 원소를 담은 컬렉션(제자리에서 셔플된다)</param>
	/// <exception cref="ArgumentNullException">seed, userId, list 중 하나가 null인 경우</exception>
	/// <exception cref="ArgumentOutOfRangeException">tick이 음수인 경우</exception>
	/// <exception cref="ArgumentException">seed 길이가 32바이트가 아닌 경우</exception>
	public static void Shuffle<T>(byte[] seed, string userId, Int64 tick, IList<T> list)
	{
		ArgumentNullException.ThrowIfNull(seed);
		ArgumentNullException.ThrowIfNull(userId);
		ArgumentNullException.ThrowIfNull(list);
		ArgumentOutOfRangeException.ThrowIfNegative(tick);
		ThrowIfInvalidSeedLength(seed);

		if (TryGetSpan(list, out Span<T> span))
		{
			Shuffle(seed, userId, tick, span);
			return;
		}

		if (list.Count <= 1)
			return;

		ShuffleCore(
			Vector128.Create<byte>(seed.AsSpan(0, 16)).AsUInt32(),
			Vector128.Create<byte>(seed.AsSpan(16, 16)).AsUInt32(),
			userId, tick, list);
	}

	/// <summary>명시한 seed로 셔플을 재현한다. <see cref="Shuffle{T}(byte[], string, Int64, IList{T})"/> 참조.</summary>
	/// <inheritdoc cref="Shuffle{T}(string, Int64, IList{T})" path="/remarks"/>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 UniqueExecutionTick 값</param>
	/// <param name="span">생성 당시와 같은 순서로 원소를 담은 스팬(제자리에서 셔플된다)</param>
	/// <exception cref="ArgumentNullException">seed 또는 userId가 null인 경우</exception>
	/// <exception cref="ArgumentOutOfRangeException">tick이 음수인 경우</exception>
	/// <exception cref="ArgumentException">seed 길이가 32바이트가 아닌 경우</exception>
	public static void Shuffle<T>(byte[] seed, string userId, Int64 tick, Span<T> span)
	{
		ArgumentNullException.ThrowIfNull(seed);
		ArgumentNullException.ThrowIfNull(userId);
		ArgumentOutOfRangeException.ThrowIfNegative(tick);
		ThrowIfInvalidSeedLength(seed);
		if (span.Length <= 1)
			return;

		ShuffleCore(
			Vector128.Create<byte>(seed.AsSpan(0, 16)).AsUInt32(),
			Vector128.Create<byte>(seed.AsSpan(16, 16)).AsUInt32(),
			userId, tick, span);
	}

	/// <summary>명시한 seed로 셔플을 재현한다. <see cref="Shuffle{T}(byte[], string, Int64, IList{T})"/> 참조.</summary>
	/// <inheritdoc cref="Shuffle{T}(string, Int64, IList{T})" path="/remarks"/>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 UniqueExecutionTick 값</param>
	/// <param name="array">생성 당시와 같은 순서로 원소를 담은 배열(제자리에서 셔플된다)</param>
	/// <exception cref="ArgumentNullException">seed, userId, array 중 하나가 null인 경우</exception>
	/// <exception cref="ArgumentOutOfRangeException">tick이 음수인 경우</exception>
	/// <exception cref="ArgumentException">seed 길이가 32바이트가 아닌 경우</exception>
	public static void Shuffle<T>(byte[] seed, string userId, Int64 tick, T[] array)
	{
		ArgumentNullException.ThrowIfNull(array);
		Shuffle(seed, userId, tick, (IList<T>)array);
	}

	/// <summary>
	/// List·배열이면 내부 저장소를 Span으로 꺼내, 스왑마다 발생하는 인터페이스 가상 호출을 없앤다.
	/// 배열은 실제 타입이 정확히 <c>T[]</c>일 때만 꺼낸다. 공변 배열(예: <c>T</c>=object에 string[])은
	/// <see cref="Span{T}"/> 생성자가 <see cref="ArrayTypeMismatchException"/>을 던지므로
	/// false를 돌려 IList 경로로 셔플하게 한다. 배열 안의 원소끼리 맞바꾸므로 IList 경로의 쓰기는 항상 성공한다.
	/// </summary>
	private static bool TryGetSpan<T>(IList<T> list, out Span<T> span)
	{
		if (list is List<T> concreteList)
		{
			span = CollectionsMarshal.AsSpan(concreteList);
			return true;
		}
		if (list is T[] array && array.GetType() == typeof(T[]))
		{
			span = array;
			return true;
		}
		span = default;
		return false;
	}

	/// <summary>
	/// Fisher-Yates 본체(Span). 호출자가 인자 검증·초기화 검사·tick 확보를 마친 뒤에만 부른다.
	/// 원소가 2개 이상임이 보장된다.
	/// </summary>
	private static void ShuffleCore<T>(Vector128<UInt32> keyLow, Vector128<UInt32> keyHigh,
		string userId, Int64 tick, Span<T> span)
	{
		Span<byte> nonce = stackalloc byte[NonceSize];
		Span<byte> block = stackalloc byte[BlockSize];
		ShuffleStream stream = new(keyLow, keyHigh, nonce, block, userId, tick);

		for (Int32 i = span.Length - 1; i > 0; --i)
		{
			Int32 j = (Int32)stream.NextIndex((UInt32)(i + 1));
			(span[i], span[j]) = (span[j], span[i]);
		}
	}

	/// <inheritdoc cref="ShuffleCore{T}(Vector128{UInt32}, Vector128{UInt32}, string, Int64, Span{T})"/>
	private static void ShuffleCore<T>(Vector128<UInt32> keyLow, Vector128<UInt32> keyHigh,
		string userId, Int64 tick, IList<T> list)
	{
		Span<byte> nonce = stackalloc byte[NonceSize];
		Span<byte> block = stackalloc byte[BlockSize];
		ShuffleStream stream = new(keyLow, keyHigh, nonce, block, userId, tick);

		for (Int32 i = list.Count - 1; i > 0; --i)
		{
			Int32 j = (Int32)stream.NextIndex((UInt32)(i + 1));
			(list[i], list[j]) = (list[j], list[i]);
		}
	}

	/// <summary>
	/// 셔플 한 번이 쓰는 keystream. 하나의 tick으로 nonce와 시작 counter를 정하고, 블록이 소진될 때마다
	/// counter만 1씩 증가시켜 다음 블록을 만든다(<see cref="FillStreamCore"/>와 같은 규칙).
	/// 덕분에 셔플 전체가 tick 하나로 재현되고, tick 소비도 셔플당 1회로 고정된다.
	/// </summary>
	private ref struct ShuffleStream
	{
		private readonly Vector128<UInt32> _keyLow;
		private readonly Vector128<UInt32> _keyHigh;
		private readonly Span<byte> _nonce;
		private readonly Span<byte> _block;
		private readonly UInt32 _baseCounter;
		private UInt32 _blockIndex;
		private Int32 _pos;

		/// <param name="keyLow">키 워드 s4..s7</param>
		/// <param name="keyHigh">키 워드 s8..s11</param>
		/// <param name="nonce">12바이트 스크래치(호출자 스택). 생성자가 전부 덮어쓴다.</param>
		/// <param name="block">64바이트 스크래치(호출자 스택). 첫 워드 요청 시 채워진다.</param>
		/// <param name="userId">keystream을 바인딩할 사용자 식별 문자열</param>
		/// <param name="tick">셔플 전체가 공유하는 고유 틱</param>
		internal ShuffleStream(Vector128<UInt32> keyLow, Vector128<UInt32> keyHigh,
			Span<byte> nonce, Span<byte> block, string userId, Int64 tick)
		{
			_keyLow = keyLow;
			_keyHigh = keyHigh;
			_nonce = nonce;
			_block = block;
			BinaryPrimitives.WriteInt64BigEndian(nonce[..8], tick);
			_baseCounter = WriteUserIdHash(userId, nonce[8..]);
			_blockIndex = 0;
			_pos = BlockSize;   // BlockSize면 다음 워드 요청 시 첫 블록을 채운다.
		}

		/// <summary>셔플용 <c>[0, range)</c> 인덱스를 모듈로 편향 없이 뽑는다.</summary>
		internal UInt32 NextIndex(UInt32 range)
		{
			// NextUInt32와 동일한 Lemire 거부 표본추출(모듈로 편향 없음). 거부/소진 시 다음 워드로 진행.
			while (true)
			{
				if (_pos > BlockSize - 4)
				{
					// counter는 [_baseCounter, _baseCounter + 블록수)를 훑는다. 블록수가 2^32 이하인 한
					// (2의 보수로 랩되더라도) 모든 블록의 counter가 달라 keystream이 겹치지 않는다.
					// Fisher-Yates는 n-1회 스왑이고 블록당 16워드라, 거부를 포함해도 필요한 블록은
					// 기댓값 기준 (n-1)/8 수준이다. n은 Int32 길이라 2^31 미만이고, 2^32블록에 도달하려면
					// 기댓값의 16배가 2^27회 이상 연속으로 나와야 해 사실상 불가능하다.
					BlockCore(_keyLow, _keyHigh, unchecked(_baseCounter + _blockIndex), _nonce, _block);
					_blockIndex++;
					_pos = 0;
				}

				UInt32 raw = BinaryPrimitives.ReadUInt32BigEndian(_block.Slice(_pos, 4));
				_pos += 4;
				if (TryReduce(raw, range, out UInt32 value))
					return value;
			}
		}
	}

	/// <summary>
	/// Lemire multiply-shift 거부표본추출로 raw를 <c>[0, range)</c>에 편향 없이 사상한다.
	/// 일반 경로는 곱셈 1회뿐이고, 모듈로는 드문 거부 후보 경로(low &lt; range)에서만 1회 수행한다.
	/// raw가 거부되면 false를 반환한다(호출자가 다음 워드로 재시도).
	/// 경계 케이스 단위 테스트를 위해 internal로 공개한다.
	/// </summary>
	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	internal static bool TryReduce(UInt32 raw, UInt32 range, out UInt32 value)
	{
		UInt64 product = (UInt64)raw * range;
		UInt32 low = (UInt32)product;
		value = (UInt32)(product >> 32);
		// threshold = 2^32 mod range. low ≥ range면 threshold(< range)보다 크므로 즉시 수락.
		return low >= range || low >= unchecked(0u - range) % range;
	}

	/// <inheritdoc cref="TryReduce(UInt32, UInt32, out UInt32)"/>
	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	internal static bool TryReduce(UInt64 raw, UInt64 range, out UInt64 value)
	{
		value = Math.BigMul(raw, range, out UInt64 low);
		// threshold = 2^64 mod range.
		return low >= range || low >= unchecked(0UL - range) % range;
	}

	/// <summary>
	/// 블록을 앞에서부터 big-endian 워드로 훑어 처음 수락된 값을 <c>[0, range)</c>로 돌려준다(AUDIT.md §3).
	/// 모든 워드가 거부되면 false를 반환한다(호출자가 새 tick의 블록으로 재시도).
	/// 아래 유도 함수들과 함께, 고정 정답값(AUDIT.md §5) 테스트를 위해 internal로 공개한다.
	/// </summary>
	internal static bool TryReduceBlock(ReadOnlySpan<byte> block, UInt32 range, out UInt32 value)
	{
		for (Int32 i = 0; i <= BlockSize - 4; i += 4)
		{
			UInt32 raw = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(i, 4));
			if (TryReduce(raw, range, out value))
				return true;
		}
		value = 0;
		return false;
	}

	/// <inheritdoc cref="TryReduceBlock(ReadOnlySpan{byte}, UInt32, out UInt32)"/>
	internal static bool TryReduceBlock(ReadOnlySpan<byte> block, UInt64 range, out UInt64 value)
	{
		for (Int32 i = 0; i <= BlockSize - 8; i += 8)
		{
			UInt64 raw = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(i, 8));
			if (TryReduce(raw, range, out value))
				return true;
		}
		value = 0;
		return false;
	}

	/// <summary>블록 앞 8바이트로 <c>[0, 1)</c> double을 유도한다(AUDIT.md §3.2).</summary>
	internal static double DoubleFromBlock(ReadOnlySpan<byte> block) =>
		(BinaryPrimitives.ReadUInt64BigEndian(block) >> 11) * (1.0 / (1UL << 53));

	/// <summary>블록 앞 4바이트로 <c>[0, 1)</c> float을 유도한다(AUDIT.md §3.2).</summary>
	internal static float SingleFromBlock(ReadOnlySpan<byte> block) =>
		(BinaryPrimitives.ReadUInt32BigEndian(block) >> 8) * (1.0f / (1U << 24));

	/// <summary>
	/// ChaCha20으로 64바이트 keystream 블록을 새 틱으로 생성해 반환한다.
	/// 동일한 seed에서 동일한 (tick, userId) 조합으로 결과를 완벽하게 재현할 수 있다.
	/// </summary>
	/// <param name="userId">결과를 바인딩할 사용자 식별 문자열(빈 문자열이면 빈 사용자)</param>
	/// <param name="tick">생성에 사용된 고유 틱 — Audit Log 저장용</param>
	/// <exception cref="InvalidOperationException">Initialize()가 호출되지 않은 경우</exception>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static byte[] GetBlockChaCha20(string userId, out Int64 tick)
	{
		// 64바이트 전부 keystream으로 덮어쓰므로 zero-init을 생략한다.
		byte[] block = GC.AllocateUninitializedArray<byte>(BlockSize);
		GetBlockChaCha20(userId, block, out tick);
		return block;
	}

	/// <summary>
	/// 64바이트 keystream 블록을 새 틱으로 생성해 <paramref name="destination"/>에 채운다(무할당).
	/// 버퍼를 재사용할 수 있어 반복 생성에 유리하다.
	/// </summary>
	/// <param name="userId">결과를 바인딩할 사용자 식별 문자열(빈 문자열이면 빈 사용자)</param>
	/// <param name="destination">최소 64바이트 출력 버퍼</param>
	/// <param name="tick">생성에 사용된 고유 틱 — Audit Log 저장용</param>
	/// <exception cref="ArgumentException">destination이 64바이트 미만인 경우</exception>
	/// <exception cref="InvalidOperationException">Initialize()가 호출되지 않은 경우</exception>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static void GetBlockChaCha20(string userId, Span<byte> destination, out Int64 tick)
	{
		ThrowIfBlockBufferTooSmall(destination);
		ThrowIfNotReady(userId);
		tick = GetUniqueExecutionTicks();
		FillBlock(userId, tick, destination);
	}

	/// <summary>
	/// 저장된 (tick, userId)로 keystream 블록을 결정론적으로 재생성한다(Audit 재현용).
	/// 생성 당시와 동일한 seed가 등록되어 있어야 같은 결과가 나온다.
	/// </summary>
	/// <inheritdoc cref="GetBlockChaCha20(string, Int64, Span{byte})" path="/remarks"/>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 UniqueExecutionTick 값</param>
	/// <exception cref="ArgumentOutOfRangeException">tick이 음수인 경우(생성 경로는 음수 tick을 발급하지 않으므로 손상된 감사 로그)</exception>
	/// <exception cref="InvalidOperationException">Initialize()가 호출되지 않은 경우</exception>
	public static byte[] GetBlockChaCha20(string userId, Int64 tick)
	{
		byte[] block = GC.AllocateUninitializedArray<byte>(BlockSize);
		GetBlockChaCha20(userId, tick, block);
		return block;
	}

	/// <summary>
	/// 저장된 (tick, userId)로 keystream 블록을 <paramref name="destination"/>에 결정론적으로 재생성한다(무할당, Audit 재현용).
	/// </summary>
	/// <remarks>
	/// <b>재현 전용이다.</b> 여기에 넘기는 <paramref name="tick"/>은 라이브러리가 발급해 감사 로그에 저장해 둔 값이어야 한다.
	/// 호출자가 임의로 정한 tick을 넘겨 새 난수를 만드는 용도로 쓰면 nonce 유일성이 깨져
	/// 같은 <c>(seed, nonce)</c>로 keystream이 재사용될 수 있다.
	/// 새 난수가 필요하면 tick을 <b>반환하는</b> 오버로드(<see cref="GetBlockChaCha20(string, out Int64)"/>)를 쓴다.
	/// </remarks>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 UniqueExecutionTick 값</param>
	/// <param name="destination">최소 64바이트 출력 버퍼</param>
	/// <exception cref="ArgumentNullException"><paramref name="userId"/>가 null인 경우</exception>
	/// <exception cref="ArgumentOutOfRangeException">tick이 음수인 경우(생성 경로는 음수 tick을 발급하지 않으므로 손상된 감사 로그)</exception>
	/// <exception cref="ArgumentException">destination이 64바이트 미만인 경우</exception>
	/// <exception cref="InvalidOperationException">Initialize()가 호출되지 않은 경우</exception>
	public static void GetBlockChaCha20(string userId, Int64 tick, Span<byte> destination)
	{
		// 인자 검증을 초기화 검사보다 먼저 한다(생성 경로와 같은 순서).
		ArgumentNullException.ThrowIfNull(userId);
		ArgumentOutOfRangeException.ThrowIfNegative(tick);
		ThrowIfBlockBufferTooSmall(destination);
		ThrowIfNotInitialized();
		FillBlock(userId, tick, destination);
	}

	/// <summary>
	/// 명시한 seed로 keystream 블록을 결정론적으로 재생성한다(과거 시드 재현용).
	/// 전역 상태와 무관하게 동작하므로 Initialize() 없이도 호출할 수 있다.
	/// </summary>
	/// <inheritdoc cref="GetBlockChaCha20(string, Int64, Span{byte})" path="/remarks"/>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 UniqueExecutionTick 값</param>
	/// <exception cref="ArgumentOutOfRangeException">tick이 음수인 경우(생성 경로는 음수 tick을 발급하지 않으므로 손상된 감사 로그)</exception>
	/// <exception cref="ArgumentException">seed 길이가 32바이트가 아닌 경우</exception>
	public static byte[] GetBlockChaCha20(byte[] seed, string userId, Int64 tick)
	{
		byte[] block = GC.AllocateUninitializedArray<byte>(BlockSize);
		GetBlockChaCha20(seed, userId, tick, block);
		return block;
	}

	/// <summary>
	/// 명시한 seed로 keystream 블록을 <paramref name="destination"/>에 결정론적으로 재생성한다(무할당, 과거 시드 재현용).
	/// 전역 상태와 무관하게 동작하므로 Initialize() 없이도 호출할 수 있다.
	/// </summary>
	/// <inheritdoc cref="GetBlockChaCha20(string, Int64, Span{byte})" path="/remarks"/>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 UniqueExecutionTick 값</param>
	/// <param name="destination">최소 64바이트 출력 버퍼</param>
	/// <exception cref="ArgumentNullException">seed 또는 userId가 null인 경우</exception>
	/// <exception cref="ArgumentOutOfRangeException">tick이 음수인 경우(생성 경로는 음수 tick을 발급하지 않으므로 손상된 감사 로그)</exception>
	/// <exception cref="ArgumentException">seed가 32바이트가 아니거나 destination이 64바이트 미만인 경우</exception>
	public static void GetBlockChaCha20(byte[] seed, string userId, Int64 tick, Span<byte> destination)
	{
		ArgumentNullException.ThrowIfNull(seed);
		ArgumentNullException.ThrowIfNull(userId);
		ArgumentOutOfRangeException.ThrowIfNegative(tick);
		ThrowIfInvalidSeedLength(seed);
		ThrowIfBlockBufferTooSmall(destination);
		FillBlock(seed, userId, tick, destination);
	}

	/// <summary>
	/// userId에 바인딩한 keystream으로 <paramref name="destination"/> 전체(임의 길이)를 새 틱으로 채운다.
	/// 64바이트 블록마다 counter를 1씩 증가시키며 생성하므로(RFC 8439 방식),
	/// 등록된 seed와 (userId, tick, 길이)만으로 전체 내용을 재현할 수 있다.
	/// 첫 64바이트는 같은 (userId, tick)의 <see cref="GetBlockChaCha20(string, Int64)"/>와 동일하다.
	/// </summary>
	/// <remarks>
	/// <paramref name="destination"/>이 비어 있으면 만들 keystream이 없으므로 <c>Shuffle</c>의 no-op과 같은 규칙을 따른다.
	/// 인자 검증은 그대로 하지만 초기화 검사와 tick 발급은 하지 않고, <paramref name="tick"/>은
	/// 발급되지 않았다는 뜻으로 <c>0</c>이 된다(발급된 tick은 항상 양수다).
	/// </remarks>
	/// <param name="userId">결과를 바인딩할 사용자 식별 문자열(빈 문자열이면 빈 사용자)</param>
	/// <param name="destination">출력 버퍼(길이 제한 없음)</param>
	/// <param name="tick">생성에 사용된 고유 틱 — Audit Log 저장용. 버퍼가 비어 있었으면 <c>0</c></param>
	/// <exception cref="ArgumentNullException"><paramref name="userId"/>가 null인 경우</exception>
	/// <exception cref="InvalidOperationException">버퍼가 비어 있지 않은데 Initialize()가 호출되지 않은 경우</exception>
	/// <exception cref="ArgumentException"><paramref name="userId"/>에 짝이 맞지 않는 서로게이트가 있는 경우(생성 경로만 검사한다)</exception>
	public static void Fill(string userId, Span<byte> destination, out Int64 tick)
	{
		ThrowIfInvalidUserId(userId);
		if (destination.IsEmpty)
		{
			tick = 0;   // 발급하지 않았음을 나타낸다.
			return;
		}

		ThrowIfNotInitialized();
		tick = GetUniqueExecutionTicks();
		FillStream(_keyVecLow, _keyVecHigh, userId, tick, destination);
	}

	/// <summary>
	/// 저장된 (tick, userId)로 keystream을 <paramref name="destination"/> 전체에 결정론적으로 재생성한다(Audit 재현용).
	/// 생성 당시와 동일한 seed가 등록되어 있어야 같은 결과가 나온다.
	/// </summary>
	/// <remarks>
	/// <b>재현 전용이다.</b> 여기에 넘기는 <paramref name="tick"/>은 라이브러리가 발급해 감사 로그에 저장해 둔 값이어야 한다.
	/// 호출자가 임의로 정한 tick을 넘겨 새 keystream을 만드는 용도로 쓰면 nonce 유일성이 깨져
	/// 같은 <c>(seed, nonce)</c>로 keystream이 재사용될 수 있다.
	/// 새 keystream이 필요하면 tick을 <b>반환하는</b> 오버로드(<see cref="Fill(string, Span{byte}, out Int64)"/>)를 쓴다.
	/// </remarks>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 UniqueExecutionTick 값</param>
	/// <param name="destination">출력 버퍼 — 생성 당시 길이 이하의 어떤 길이든 동일한 접두(prefix)를 얻는다</param>
	/// <exception cref="ArgumentNullException"><paramref name="userId"/>가 null인 경우</exception>
	/// <exception cref="ArgumentOutOfRangeException">tick이 음수인 경우(생성 경로는 음수 tick을 발급하지 않으므로 손상된 감사 로그)</exception>
	/// <exception cref="InvalidOperationException">Initialize()가 호출되지 않은 경우</exception>
	public static void Fill(string userId, Int64 tick, Span<byte> destination)
	{
		ArgumentNullException.ThrowIfNull(userId);
		ArgumentOutOfRangeException.ThrowIfNegative(tick);
		ThrowIfNotInitialized();
		FillStream(_keyVecLow, _keyVecHigh, userId, tick, destination);
	}

	/// <summary>
	/// 명시한 seed로 keystream을 <paramref name="destination"/> 전체에 결정론적으로 재생성한다(과거 시드 재현용).
	/// 전역 상태와 무관하게 동작하므로 Initialize() 없이도 호출할 수 있다.
	/// </summary>
	/// <inheritdoc cref="Fill(string, Int64, Span{byte})" path="/remarks"/>
	/// <param name="seed">생성 당시 사용한 32바이트 seed</param>
	/// <param name="userId">생성 당시 사용한 사용자 식별 문자열</param>
	/// <param name="tick">생성 당시 기록된 UniqueExecutionTick 값</param>
	/// <param name="destination">출력 버퍼 — 생성 당시 길이 이하의 어떤 길이든 동일한 접두(prefix)를 얻는다</param>
	/// <exception cref="ArgumentNullException">seed 또는 userId가 null인 경우</exception>
	/// <exception cref="ArgumentOutOfRangeException">tick이 음수인 경우(생성 경로는 음수 tick을 발급하지 않으므로 손상된 감사 로그)</exception>
	/// <exception cref="ArgumentException">seed 길이가 32바이트가 아닌 경우</exception>
	public static void Fill(byte[] seed, string userId, Int64 tick, Span<byte> destination)
	{
		ArgumentNullException.ThrowIfNull(seed);
		ArgumentNullException.ThrowIfNull(userId);
		ArgumentOutOfRangeException.ThrowIfNegative(tick);
		ThrowIfInvalidSeedLength(seed);

		FillStream(
			Vector128.Create<byte>(seed.AsSpan(0, 16)).AsUInt32(),
			Vector128.Create<byte>(seed.AsSpan(16, 16)).AsUInt32(),
			userId, tick, destination);
	}

	/// <summary>
	/// (tick, userId)로 nonce와 시작 counter를 구성해 destination 전체를 채운다.
	/// 호출자가 인자 검증·초기화 검사·tick 확보를 마친 뒤에만 부른다.
	/// </summary>
	private static void FillStream(Vector128<UInt32> keyLow, Vector128<UInt32> keyHigh,
		string userId, Int64 tick, Span<byte> destination)
	{
		Span<byte> nonce = stackalloc byte[NonceSize];
		BinaryPrimitives.WriteInt64BigEndian(nonce[..8], tick);
		UInt32 counter = WriteUserIdHash(userId, nonce[8..]);

		FillStreamCore(keyLow, keyHigh, counter, nonce, destination);
	}

	/// <summary>
	/// destination을 64바이트 블록 단위로 채우고, 블록마다 counter를 1씩 증가시킨다.
	/// 64바이트 미만의 꼬리는 임시 블록을 생성해 앞부분만 복사한다.
	/// </summary>
	private static void FillStreamCore(Vector128<UInt32> keyLow, Vector128<UInt32> keyHigh, UInt32 counter,
		ReadOnlySpan<byte> nonce, Span<byte> destination)
	{
		// RFC 8439는 (key, nonce)당 counter 공간을 2^32블록(=256GiB)으로 제한한다. 이 한 번의 호출이
		// 쓰는 counter 구간은 [counter, counter + blocks - 1]이며, blocks가 2^32 이하인 한 (시작값에서
		// 2의 보수로 랩되더라도) 모든 블록의 counter가 서로 달라 keystream이 겹치지 않는다.
		// Span<byte>의 길이는 Int32(<= ~2GiB, 약 3355만 블록)라 단일 호출에서 이 한계를 넘는 것은 불가능하므로
		// 가드를 두지 않는다(타입이 보장하는 불변식이라 검사식을 써도 항상 참이다).

		while (destination.Length >= BlockSize)
		{
			BlockCore(keyLow, keyHigh, counter, nonce, destination);
			destination = destination[BlockSize..];
			counter = unchecked(counter + 1);
		}

		if (!destination.IsEmpty)
		{
			Span<byte> tail = stackalloc byte[BlockSize];
			BlockCore(keyLow, keyHigh, counter, nonce, tail);
			tail[..destination.Length].CopyTo(destination);
		}
	}

	/// <summary>
	/// 전역 seed 미등록이면 던진다. tick을 발급하는 경로는 발급 전에 이 검사를 통과해야 한다:
	/// 플래그의 acquire 읽기가 성공하면 Initialize가 모든 슬롯 카운터에 resume 바닥값을 적용하는
	/// 루프(InterlockedMax × SlotCount)가 그보다 먼저 완료된 것이므로, 어느 슬롯에서 발급되든
	/// 이후 tick이 반드시 resumeAfterTick을 초과한다.
	/// (검사 없이 tick을 먼저 발급하면 Initialize와 경합 시 바닥값 미적용 tick이 나올 수 있다.)
	/// </summary>
	private static void ThrowIfNotInitialized()
	{
		if (!Volatile.Read(ref _seedRegistered))
			throw new InvalidOperationException("AuditableRandom.Initialize()를 먼저 호출해야 합니다.");
	}

	/// <summary>
	/// tick을 발급하는 경로의 사전 검사. 잘못된 userId를 tick 발급보다 먼저 거부해,
	/// 실패할 호출이 프로세스 전역에서 유일한 tick을 소모하지 않게 한다.
	/// (검증을 <see cref="WriteUserIdHash"/>에만 맡기면 tick 발급 뒤에 던지게 된다.)
	/// </summary>
	private static void ThrowIfNotReady(string userId)
	{
		ThrowIfInvalidUserId(userId);
		ThrowIfNotInitialized();
	}

	/// <summary>
	/// 생성(tick 발급) 경로의 userId 검사. null과, 짝이 맞지 않는 서로게이트가 든 문자열을 거부한다.
	/// </summary>
	/// <remarks>
	/// userId는 UTF-16 메모리 표현 그대로 해싱된다(docs/AUDIT.md §2.1). 짝 없는 서로게이트는 UTF-8 등으로
	/// 저장·전송되는 순간 U+FFFD로 치환되어, 감사 로그에서 읽어 온 userId로는 원래 해시가 나오지 않는다.
	/// 재현이 조용히 깨지는 값을 생성 시점에 막는 것이다.
	/// 재현 경로는 검사하지 않는다 — 이 검사 이전에 발급·기록된 로그도 그대로 재현할 수 있어야 하기 때문이다.
	/// </remarks>
	private static void ThrowIfInvalidUserId(string userId)
	{
		ArgumentNullException.ThrowIfNull(userId);
		if (!IsWellFormedUtf16(userId))
		{
			throw new ArgumentException(
				"userId에 짝이 맞지 않는 서로게이트가 있습니다. 저장·전송 중 문자가 치환되어 감사 재현이 깨지므로 거부합니다.",
				nameof(userId));
		}
	}

	/// <summary>
	/// 짝이 맞지 않는 서로게이트가 없으면 true. 대부분의 userId는 서로게이트가 아예 없으므로
	/// 벡터화된 범위 탐색 한 번으로 끝나고, 서로게이트를 만난 뒤부터만 문자 단위로 검사한다.
	/// </summary>
	internal static bool IsWellFormedUtf16(ReadOnlySpan<char> value)
	{
		Int32 i = value.IndexOfAnyInRange('\uD800', '\uDFFF');
		if (i < 0)
			return true;

		for (; i < value.Length; i++)
		{
			char c = value[i];
			if (!char.IsSurrogate(c))
				continue;
			if (!char.IsHighSurrogate(c) || i + 1 >= value.Length || !char.IsLowSurrogate(value[i + 1]))
				return false;
			i++;   // 짝을 이룬 low surrogate를 건너뛴다.
		}
		return true;
	}

	private static void ThrowIfInvalidSeedLength(ReadOnlySpan<byte> seed)
	{
		if (seed.Length != KeySize)
		{
			throw new ArgumentException(
				$"seed는 {KeySize}바이트여야 합니다. (실제: {seed.Length}바이트)",
				nameof(seed));
		}
	}

	private static void ThrowIfBlockBufferTooSmall(Span<byte> destination)
	{
		if (destination.Length < BlockSize)
		{
			throw new ArgumentException(
				$"destination은 최소 {BlockSize}바이트여야 합니다. (실제: {destination.Length}바이트)",
				nameof(destination));
		}
	}

	/// <summary>
	/// (tick, userId)로 nonce를 구성해 destination(최소 64바이트)에 전역 seed의 keystream을 채운다.
	/// 초기화 검사는 호출자 몫이다 — 생성 경로는 tick 발급 전에 <see cref="ThrowIfNotReady"/>로 이미 검사하므로
	/// 여기서 다시 하면 추출마다 volatile 읽기가 한 번 더 든다.
	/// </summary>
	private static void FillBlock(string userId, Int64 tick, Span<byte> destination)
	{
		Span<byte> nonce = stackalloc byte[NonceSize];
		BinaryPrimitives.WriteInt64BigEndian(nonce[..8], tick);
		UInt32 counter = WriteUserIdHash(userId, nonce[8..]);

		BlockCore(_keyVecLow, _keyVecHigh, counter, nonce, destination);
	}

	/// <summary>
	/// 명시한 seed로 nonce를 구성해 destination(최소 64바이트)에 keystream을 채운다.
	/// </summary>
	private static void FillBlock(byte[] seed, string userId, Int64 tick, Span<byte> destination)
	{
		Span<byte> nonce = stackalloc byte[NonceSize];
		BinaryPrimitives.WriteInt64BigEndian(nonce[..8], tick);
		UInt32 counter = WriteUserIdHash(userId, nonce[8..]);

		ChaCha20Block(seed, nonce, counter, destination);
	}

	/// <summary>
	/// RFC 8439 ChaCha20 블록 함수. 주어진 (key 32바이트, nonce 12바이트, counter)로
	/// 64바이트 keystream 블록 하나를 destination 앞 64바이트에 little-endian으로 기록한다.
	/// 리틀엔디안 환경 가정(키/논스/출력을 LE로 적재·기록).
	/// </summary>
	internal static void ChaCha20Block(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, UInt32 counter,
		Span<byte> destination)
	{
		Vector128<UInt32> keyLow = Vector128.Create<byte>(key.Slice(0, 16)).AsUInt32();
		Vector128<UInt32> keyHigh = Vector128.Create<byte>(key.Slice(16, 16)).AsUInt32();
		BlockCore(keyLow, keyHigh, counter, nonce, destination);
	}

	/// <summary>
	/// ChaCha20 블록 함수의 SIMD 본체. 상태 4행을 Vector128 4개(a,b,c,d)로 두고
	/// 컬럼/대각 라운드를 4-lane 병렬로 수행한다. 대각 라운드는 b,c,d의 lane을 회전(diagonalize)해
	/// 컬럼 연산을 재사용한 뒤 되돌린다.
	/// </summary>
	private static void BlockCore(Vector128<UInt32> keyLow, Vector128<UInt32> keyHigh, UInt32 counter,
		ReadOnlySpan<byte> nonce, Span<byte> destination)
	{
		// 아래 셔플은 전부 인덱스가 컴파일 타임 상수이자 범위 내라, JIT이 단일 명령(PSHUFD/PSHUFB)으로 접는다.
		// Vector128.ShuffleNative로 바꿔도 차이가 없음을 측정으로 확인했다
		// (Ryzen 9 5950X / .NET 10 / x86-64-v3: 65.57ns vs 65.47ns, 신뢰구간 겹침).
		// 재측정하려면 Benchmarks의 ShuffleIntrinsicBenchmarks를 돌린다.

		// lane 회전용 셔플 인덱스. result[i] = v[idx[i]].
		Vector128<UInt32> shuf1 = Vector128.Create(1u, 2u, 3u, 0u); // 왼쪽 1칸
		Vector128<UInt32> shuf2 = Vector128.Create(2u, 3u, 0u, 1u); // 2칸(자기역원)
		Vector128<UInt32> shuf3 = Vector128.Create(3u, 0u, 1u, 2u); // 3칸(= 1칸의 역)

		// 32비트 워드의 회전 16/8을 바이트 셔플 1연산으로 수행한다(x86 PSHUFB, ARM TBL).
		// LE lane 바이트 [b0,b1,b2,b3] 기준 ROL16→[b2,b3,b0,b1], ROL8→[b3,b0,b1,b2].
		Vector128<byte> rot16 = Vector128.Create((byte)2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
		Vector128<byte> rot8 = Vector128.Create((byte)3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);

		Vector128<UInt32> a0 = Vector128.Create(0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u);
		Vector128<UInt32> b0 = keyLow;
		Vector128<UInt32> c0 = keyHigh;
		Vector128<UInt32> d0 = Vector128.Create(
			counter,
			BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(0, 4)),
			BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(4, 4)),
			BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(8, 4)));

		Vector128<UInt32> a = a0, b = b0, c = c0, d = d0;

		for (Int32 i = 0; i < 10; i++)
		{
			// 컬럼 라운드
			a += b; d = RotateLeftBytes(d ^ a, rot16);
			c += d; b = RotateLeft(b ^ c, 12);
			a += b; d = RotateLeftBytes(d ^ a, rot8);
			c += d; b = RotateLeft(b ^ c, 7);

			// 대각화
			b = Vector128.Shuffle(b, shuf1);
			c = Vector128.Shuffle(c, shuf2);
			d = Vector128.Shuffle(d, shuf3);

			// 대각 라운드(컬럼 연산 재사용)
			a += b; d = RotateLeftBytes(d ^ a, rot16);
			c += d; b = RotateLeft(b ^ c, 12);
			a += b; d = RotateLeftBytes(d ^ a, rot8);
			c += d; b = RotateLeft(b ^ c, 7);

			// 대각화 되돌리기
			b = Vector128.Shuffle(b, shuf3);
			c = Vector128.Shuffle(c, shuf2);
			d = Vector128.Shuffle(d, shuf1);
		}

		a += a0; b += b0; c += c0; d += d0;

		a.AsByte().CopyTo(destination[..16]);
		b.AsByte().CopyTo(destination.Slice(16, 16));
		c.AsByte().CopyTo(destination.Slice(32, 16));
		d.AsByte().CopyTo(destination.Slice(48, 16));
	}

	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	private static Vector128<UInt32> RotateLeft(Vector128<UInt32> v, Int32 n) =>
		Vector128.ShiftLeft(v, n) | Vector128.ShiftRightLogical(v, 32 - n);

	/// <summary>회전량이 8의 배수(16/8)일 때 shift-or 대신 바이트 셔플 1연산으로 회전한다.</summary>
	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	private static Vector128<UInt32> RotateLeftBytes(Vector128<UInt32> v, Vector128<byte> mask) =>
		Vector128.Shuffle(v.AsByte(), mask).AsUInt32();

	/// <summary>
	/// xxHash3(userId)의 64비트로 userId를 키스트림에 바인딩한다.
	/// 상위 32비트는 nonce 하위에 쓰고, 하위 32비트는 counter로 반환한다.
	/// 보안은 비밀 seed에 의존하므로 여기서는 암호 해시가 필요 없다(분포만 양호하면 충분).
	/// 성능을 위해 UTF-8 인코딩 없이 문자열의 UTF-16 바이트를 그대로 해싱한다.
	/// (출력이 리틀엔디안 환경에 묶이지만 .NET 실행 환경은 사실상 모두 LE다.)
	/// 정규화하지 않으므로 코드 단위가 하나라도 다르면(NFC/NFD 차이 포함) 다른 해시가 된다.
	/// 빈 userId는 사전 계산값을 재사용한다.
	/// </summary>
	private static UInt32 WriteUserIdHash(string userId, Span<byte> nonceTail)
	{
		ArgumentNullException.ThrowIfNull(userId);
		UInt64 hash = userId.Length == 0
			? _emptyUserIdHash
			: XxHash3.HashToUInt64(MemoryMarshal.AsBytes(userId.AsSpan()));

		BinaryPrimitives.WriteUInt32BigEndian(nonceTail, (UInt32)(hash >> 32));
		return (UInt32)hash;
	}

	private static Int64 GetUniqueExecutionTicks()
	{
		// 슬롯은 관리 스레드 ID로 고른다. 스레드가 살아 있는 동안 슬롯이 바뀌지 않으므로
		// 한 스레드가 발급받는 tick은 발급 순서대로 증가한다.
		// 프로세서 ID로 고르면 캐시 지역성은 더 좋지만, 스레드가 코어를 옮길 때 슬롯이 바뀌어
		// 방금 발급한 값보다 작은 tick이 나올 수 있다. 유일성은 유지되나 그 순서 보장을 잃는데,
		// 스레드 ID로도 32스레드까지 거의 선형으로 확장되므로 순서 보장을 택했다.
		Int32 slot = Environment.CurrentManagedThreadId & SlotMask;
		ref Int64 cell = ref _tickCells[slot * CellStride];

		// 경과 타임스탬프를 100ns 단위로 환산해 _tickBase(UtcNow.Ticks, 100ns 단위)에 더하고,
		// 하위 SlotBits를 슬롯 번호로 덮어 저장 불변식을 맞춘다. 이렇게 만든 timeSlotted를 이후
		// "시각 기준값"이라 부른다 — 실제로 흐른 시각을 나타내며, 발급마다 무조건 오르는 슬롯 카운터
		// (captured + SlotCount)와 Math.Max로 겨뤄 큰 쪽이 tick이 된다.
		// 해상도가 10MHz면 환산이 항등이라 부동소수 곱을 생략한다.
		// 이 읽기는 CAS 루프 밖에 둔다. 안에 두면 재시도마다 타임스탬프를 다시 읽어, 경합이 심할수록
		// 재시도가 늘고 재시도가 늘수록 타임스탬프 읽기가 늘어나는 되먹임이 생긴다.
		// 재시도가 잦은 구간은 카운터가 시각 기준값을 앞질러 달리는 구간이라 어차피 captured + SlotCount가
		// 선택되므로, 갱신된 시각은 쓰이지도 않는다.
		Int64 elapsed = Stopwatch.GetTimestamp() - _startTimestamp;
		Int64 elapsed100ns = ToHundredNanoseconds(elapsed);
		Int64 timeSlotted = ((_tickBase + elapsed100ns) & ~(Int64)SlotMask) | (UInt32)slot;

		Int64 captured, next;
		do
		{
			captured = Interlocked.Read(ref cell);
			// 두 분기 모두 하위 SlotBits가 슬롯 번호로 유지된다(timeSlotted는 구성이 그렇고,
			// captured + SlotCount는 하위 비트를 건드리지 않는다). next는 항상 captured보다 크므로
			// CAS에 성공한 스레드만 그 값을 가져가고 슬롯 카운터는 단조 증가한다.
			next = Math.Max(timeSlotted, captured + SlotCount);
		}
		while (Interlocked.CompareExchange(ref cell, next, captured) != captured);

		return next;
	}

	/// <summary>
	/// Stopwatch 타임스탬프 경과분을 100ns 단위(<see cref="DateTime.Ticks"/>)로 환산한다.
	/// 10MHz면 항등이라 그대로 쓰고, 10MHz의 정수배면(Linux의 1GHz) 정수 나눗셈 한 번으로 끝내며,
	/// 그 외 드문 주파수만 부동소수 곱으로 떨어진다. 셋 다 0으로 향하는 절삭이라 결과가 일치한다.
	/// 실행 플랫폼은 세 경로 중 하나만 타므로, 나머지 경로도 검증할 수 있도록
	/// 주파수를 인자로 받는 오버로드를 internal로 공개한다.
	/// </summary>
	[MethodImpl(MethodImplOptions.AggressiveInlining)]
	private static Int64 ToHundredNanoseconds(Int64 elapsed) =>
		ToHundredNanoseconds(elapsed, _tickScaleIsIdentity, _tickDivisor, _tickScale);

	/// <summary>
	/// 임의의 주파수로 환산한다. 실행 경로가 쓰는 선택자(항등 여부·나눗수·계수)를 그 주파수로부터
	/// 똑같이 유도해 <see cref="ToHundredNanoseconds(Int64, bool, Int64, double)"/>에 넘기므로,
	/// 이 오버로드를 검증하면 실행 경로도 함께 검증된다.
	/// </summary>
	/// <param name="elapsed">Stopwatch 타임스탬프 경과분(음수가 아니어야 한다)</param>
	/// <param name="frequency">환산에 쓸 <see cref="Stopwatch.Frequency"/> 값</param>
	internal static Int64 ToHundredNanoseconds(Int64 elapsed, Int64 frequency) =>
		ToHundredNanoseconds(elapsed, frequency == HundredNanosecondFrequency, TickDivisorFor(frequency),
			(double)HundredNanosecondFrequency / frequency);

	/// <summary>환산 본체. 실행 경로와 테스트 경로가 이 하나를 공유한다.</summary>
	private static Int64 ToHundredNanoseconds(Int64 elapsed, bool isIdentity, Int64 divisor, double scale)
	{
		if (isIdentity)
			return elapsed;
		if (divisor != 0L)
			return elapsed / divisor;
		return (Int64)(elapsed * scale);
	}

	/// <summary>
	/// 주파수가 100ns 단위의 정수배면 그 배수를, 아니면 0(정수 경로 없음)을 돌려준다.
	/// 항등(10MHz)도 0으로 두어 나눗셈 대신 항등 분기를 타게 한다.
	/// </summary>
	internal static Int64 TickDivisorFor(Int64 frequency) =>
		frequency != HundredNanosecondFrequency && frequency % HundredNanosecondFrequency == 0
			? frequency / HundredNanosecondFrequency
			: 0L;

	/// <summary>location 값을 value 미만일 때만 value로 끌어올린다(원자적).</summary>
	private static void InterlockedMax(ref Int64 location, Int64 value)
	{
		Int64 captured;
		do
		{
			captured = Interlocked.Read(ref location);
			if (captured >= value)
				return;
		}
		while (Interlocked.CompareExchange(ref location, value, captured) != captured);
	}
}
