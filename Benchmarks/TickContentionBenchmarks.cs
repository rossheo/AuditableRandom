using System.Buffers.Binary;
using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Columns;
using BenchmarkDotNet.Configs;
using BenchmarkDotNet.Exporters;
using BenchmarkDotNet.Jobs;
using BenchmarkDotNet.Loggers;
using BenchmarkDotNet.Toolchains.InProcess.Emit;
using Witness;

namespace Benchmarks;

/// <summary>
/// <c>AuditableRandom.GetUniqueExecutionTicks()</c>의 tick 발급이 멀티스레드에서 얼마나 경합하는지
/// 측정한다. 현재 구현(슬롯 분할)과 함께, 그 이전 단계였던 전역 CAS 카운터 변형들을 기준선으로
/// 남겨 두어 각 단계가 얼마를 벌었는지 한 표에서 비교할 수 있게 했다.
/// <para>
/// 총 연산 수(<see cref="TotalOps"/>)를 스레드 수와 무관하게 고정하고 스레드마다
/// <c>TotalOps / ThreadCount</c>번씩 나눠 수행한다. <c>OperationsPerInvoke</c>가
/// 같은 값으로 걸려 있으므로 리포트의 Mean은 곧 <b>연산 1회당 ns</b>이고, 스레드 수가 늘 때
/// 이 값이 커지는 정도가 그대로 경합 비용이다.
/// </para>
/// <para>
/// 워커 스레드는 <see cref="GlobalSetup"/>에서 한 번만 만들고 <see cref="Barrier"/>로 라운드를
/// 여닫는다. 매 측정마다 스레드를 새로 만들면 스레드 생성 비용이 측정값을 덮어버리기 때문이다.
/// </para>
/// </summary>
[Config(typeof(InProcessConfig))]
public class TickContentionBenchmarks
{
	private sealed class InProcessConfig : ManualConfig
	{
		public InProcessConfig()
		{
			// 한 번의 Invoke가 이미 수십 ms라 BDN이 이를 더 반복하게 두지 않는다.
			AddJob(Job.MediumRun
				.WithToolchain(InProcessEmitToolchain.Instance)
				.WithInvocationCount(1)
				.WithUnrollFactor(1));
			AddColumnProvider(DefaultColumnProviders.Instance);
			AddLogger(ConsoleLogger.Default);
			AddExporter(MarkdownExporter.Default);
		}
	}

	/// <summary>스레드 수와 무관하게 고정되는 총 연산 수.</summary>
	private const int TotalOps = 1_000_000;

	[Params(1, 2, 4, 8, 16, 32)]
	public int ThreadCount { get; set; }

	// ── 라이브러리 원본과 동일한 tick 산출 상수 ────────────────────────────────

	private static readonly long _tickBase = DateTime.UtcNow.Ticks;
	private static readonly long _startTimestamp = Stopwatch.GetTimestamp();
	private static readonly double _tickScale = 10_000_000.0 / Stopwatch.Frequency;
	private static readonly bool _tickScaleIsIdentity = Stopwatch.Frequency == 10_000_000L;

	// 변형마다 독립된 공유 카운터를 둔다(한 카운터를 공유하면 변형끼리 상태가 섞인다).
	private static long _casTick;
	private static long _casVolatileTick;
	private static long _casHoistedTick;
	private static long _incTick;

	// 분할(partitioned) 설계용 슬롯 카운터. 라이브러리에 반영된 구조와 동일하게, 카운터를 스레드가
	// 아니라 슬롯에 매어 두고(슬롯을 물려받는 스레드가 이전 스레드의 진행도를 이어받아야 한다)
	// 캐시라인당 하나씩 띄운다.
	private const int SlotBits = 6;
	private const int SlotCount = 1 << SlotBits;
	private const int SlotMask = SlotCount - 1;
	private const int CellStride = 64 / sizeof(long);
	private static readonly long[] _tickCells = CreateTickCells();

	private static long[] CreateTickCells()
	{
		long[] cells = new long[SlotCount * CellStride];
		for (int i = 0; i < SlotCount; i++)
			cells[i * CellStride] = i;
		return cells;
	}

	// 검토 대상 제안(ThreadLocal + Interlocked)의 컴파일 가능한 최소 재현.
	// ThreadLocal<long>.Value는 프로퍼티라 ref로 넘길 수 없어 박스 객체의 필드로 우회했다.
	private sealed class TickBox { public long Value; }
	private static readonly ThreadLocal<TickBox> _tlBox = new(() => new TickBox(), trackAllValues: true);

	// 라이브러리 원본 메서드(복사본이 원본을 대표하는지 교차 확인용).
	private static readonly Func<long> _realGetUniqueExecutionTicks = CreateRealDelegate();

	private static Func<long> CreateRealDelegate()
	{
		MethodInfo method = typeof(AuditableRandom).GetMethod(
			"GetUniqueExecutionTicks", BindingFlags.NonPublic | BindingFlags.Static)
			?? throw new MissingMethodException(nameof(AuditableRandom), "GetUniqueExecutionTicks");
		return (Func<long>)method.CreateDelegate(typeof(Func<long>));
	}

	// ── 워커 스레드 하네스 ─────────────────────────────────────────────────────

	private enum Mode
	{
		Empty,
		TimestampOnly,
		CasLoop,
		CasLoopVolatileRead,
		CasHoistedTimestamp,
		IncrementOnly,
		Partitioned,
		ThreadLocalProposal,
		RealLibraryCall,
		NextInt32Full,
		NextInt32WithHoistedTick,
		NextInt32WithPartitionedTick,
	}

	private Barrier _barrier = null!;
	private Thread[] _workers = null!;
	private volatile bool _stop;
	private volatile Mode _mode;
	private int _opsPerThread;
	// 최적화로 루프가 통째로 사라지지 않도록 결과를 흘려보낸다. 캐시라인당 하나씩 띄워 false sharing을 막는다.
	private long[] _sink = null!;

	[GlobalSetup]
	public void GlobalSetup()
	{
		if (!AuditableRandom.IsInitialized)
		{
			byte[] seed = new byte[32];
			RandomNumberGenerator.Fill(seed);
			AuditableRandom.Initialize(seed);
		}

		_opsPerThread = TotalOps / ThreadCount;
		_sink = new long[ThreadCount * 8];
		_stop = false;
		_barrier = new Barrier(ThreadCount + 1);
		_workers = new Thread[ThreadCount];

		for (int i = 0; i < ThreadCount; i++)
		{
			int slot = i;
			Thread t = new(() => WorkerLoop(slot)) { IsBackground = true, Name = $"tick-worker-{slot}" };
			_workers[i] = t;
			t.Start();
		}
	}

	[GlobalCleanup]
	public void GlobalCleanup()
	{
		_stop = true;
		_barrier.SignalAndWait();   // 워커를 깨워 종료시킨다.
		foreach (Thread t in _workers)
			t.Join();
		_barrier.Dispose();
	}

	[IterationSetup]
	public void IterationSetup()
	{
		// 전역 카운터 변형들을 현재 시각 근처로 되돌린다. 라운드를 거듭하며 카운터가 실제 시각보다
		// 한참 앞서 있으면 모든 호출이 곧바로 증분 분기를 타서 시작 조건이 달라진다.
		// 슬롯 카운터(_tickCells)는 되돌리지 않는다. 라이브러리 자신도 되돌지 않으므로,
		// RealLibraryCall과 Partitioned를 같은 조건에서 비교하려면 그대로 두어야 한다.
		long now = _tickBase + Elapsed100ns();
		Volatile.Write(ref _casTick, now);
		Volatile.Write(ref _casVolatileTick, now);
		Volatile.Write(ref _casHoistedTick, now);
		Volatile.Write(ref _incTick, now);
	}

	private void WorkerLoop(int slot)
	{
		while (true)
		{
			_barrier.SignalAndWait();
			if (_stop)
				return;

			_sink[slot * 8] = RunRound(_mode, _opsPerThread, slot);

			_barrier.SignalAndWait();
		}
	}

	/// <summary>모드를 한 번만 읽고 타이트 루프를 돈다(연산마다 분기/간접 호출이 끼지 않도록).</summary>
	private static long RunRound(Mode mode, int ops, int slot)
	{
		long acc = 0;
		switch (mode)
		{
			case Mode.Empty:
				for (int i = 0; i < ops; i++)
					acc += i;
				break;
			case Mode.TimestampOnly:
				for (int i = 0; i < ops; i++)
					acc += Stopwatch.GetTimestamp();
				break;
			case Mode.CasLoop:
				for (int i = 0; i < ops; i++)
					acc += CasLoopTick();
				break;
			case Mode.CasLoopVolatileRead:
				for (int i = 0; i < ops; i++)
					acc += CasLoopVolatileReadTick();
				break;
			case Mode.CasHoistedTimestamp:
				for (int i = 0; i < ops; i++)
					acc += CasHoistedTick();
				break;
			case Mode.IncrementOnly:
				for (int i = 0; i < ops; i++)
					acc += Interlocked.Increment(ref _incTick);
				break;
			case Mode.Partitioned:
				for (int i = 0; i < ops; i++)
					acc += PartitionedTick(slot);
				break;
			case Mode.ThreadLocalProposal:
				for (int i = 0; i < ops; i++)
					acc += ThreadLocalProposalTick();
				break;
			case Mode.RealLibraryCall:
				for (int i = 0; i < ops; i++)
					acc += _realGetUniqueExecutionTicks();
				break;
			case Mode.NextInt32Full:
				for (int i = 0; i < ops; i++)
					acc += AuditableRandom.NextInt32(1_000_000);
				break;
			case Mode.NextInt32WithHoistedTick:
				for (int i = 0; i < ops; i++)
					acc += NextUInt32Replica(1_000_000, CasHoistedTick());
				break;
			case Mode.NextInt32WithPartitionedTick:
				for (int i = 0; i < ops; i++)
					acc += NextUInt32Replica(1_000_000, PartitionedTick(slot));
				break;
		}
		return acc;
	}

	/// <summary>
	/// 라이브러리의 <c>AuditableRandom.NextUInt32(string, UInt32, out Int64)</c>에서 tick 발급만 떼어낸 사본.
	/// tick을 인자로 받아, 대안 tick 소스를 썼을 때의 end-to-end 비용을 잰다.
	/// 거부(rejection) 시 원본은 tick을 새로 발급하지만, 여기서는 같은 블록 안에서 다음 워드로 넘어가는
	/// 원본의 내부 루프까지만 재현한다(range=10^6에서 64바이트 블록 전체가 거부될 확률은 사실상 0).
	/// <para>
	/// <b>사용 예시로 삼지 말 것.</b> 여기서는 호출자가 정한 tick을 <c>GetBlockChaCha20</c>에 넘기는데,
	/// 이는 <c>GetBlockChaCha20</c>의 remarks가 경고하는 오용이다(nonce 유일성이 호출자 책임이 된다).
	/// 이 벤치마크에서만 성립하는 이유는 넘기는 tick이 유일성을 보장하는 발급기에서 나오기 때문이다.
	/// </para>
	/// </summary>
	private static uint NextUInt32Replica(uint maxExclusive, long tick)
	{
		Span<byte> block = stackalloc byte[64];
		AuditableRandom.GetBlockChaCha20(string.Empty, tick, block);
		for (int i = 0; i <= 64 - 4; i += 4)
		{
			uint raw = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(i, 4));
			if (TryReduce(raw, maxExclusive, out uint value))
				return value;
		}
		return 0;
	}

	/// <summary>라이브러리 <c>AuditableRandom.TryReduce</c>의 사본(Benchmarks는 InternalsVisibleTo 대상이 아니다).</summary>
	private static bool TryReduce(uint raw, uint range, out uint value)
	{
		ulong product = (ulong)raw * range;
		uint low = (uint)product;
		value = (uint)(product >> 32);
		return low >= range || low >= unchecked(0u - range) % range;
	}

	private void RunAll(Mode mode)
	{
		_mode = mode;
		_barrier.SignalAndWait();   // 라운드 시작
		_barrier.SignalAndWait();   // 라운드 종료 대기
	}

	// ── tick 산출 변형들 ───────────────────────────────────────────────────────

	private static long Elapsed100ns()
	{
		long elapsed = Stopwatch.GetTimestamp() - _startTimestamp;
		return _tickScaleIsIdentity ? elapsed : (long)(elapsed * _tickScale);
	}

	/// <summary>
	/// 슬롯 분할 이전의 구현. 전역 카운터 하나를 CAS로 갱신하고, 재시도할 때마다 타임스탬프를
	/// 다시 읽었다. 지금은 라이브러리에 없는 코드이며, 개선 폭을 재기 위한 기준선으로만 남겨 둔다.
	/// </summary>
	private static long CasLoopTick()
	{
		long captured, next;
		do
		{
			captured = Interlocked.Read(ref _casTick);
			long elapsed = Stopwatch.GetTimestamp() - _startTimestamp;
			long elapsed100ns = _tickScaleIsIdentity ? elapsed : (long)(elapsed * _tickScale);
			next = Math.Max(_tickBase + elapsed100ns, captured + 1);
		}
		while (Interlocked.CompareExchange(ref _casTick, next, captured) != captured);

		return next;
	}

	/// <summary>Interlocked.Read를 Volatile.Read로 바꾼 것 외에는 원본과 동일.</summary>
	private static long CasLoopVolatileReadTick()
	{
		long captured, next;
		do
		{
			captured = Volatile.Read(ref _casVolatileTick);
			long elapsed = Stopwatch.GetTimestamp() - _startTimestamp;
			long elapsed100ns = _tickScaleIsIdentity ? elapsed : (long)(elapsed * _tickScale);
			next = Math.Max(_tickBase + elapsed100ns, captured + 1);
		}
		while (Interlocked.CompareExchange(ref _casVolatileTick, next, captured) != captured);

		return next;
	}

	/// <summary>
	/// <see cref="CasLoopTick"/>에서 타임스탬프 읽기만 CAS 루프 밖으로 끌어올린 중간 단계.
	/// 전역 카운터는 그대로라 경합은 남는다. 이것도 지금은 라이브러리에 없는 코드이며,
	/// 슬롯 분할이 그 위에 얼마를 더 벌었는지 보기 위한 기준선이다.
	/// </summary>
	private static long CasHoistedTick()
	{
		long timeTick = _tickBase + Elapsed100ns();

		long captured, next;
		do
		{
			captured = Interlocked.Read(ref _casHoistedTick);
			next = Math.Max(timeTick, captured + 1);
		}
		while (Interlocked.CompareExchange(ref _casHoistedTick, next, captured) != captured);

		return next;
	}

	/// <summary>
	/// tick 하위 비트를 슬롯 번호로 예약해 전역 카운터 경합을 없앤 설계(AuditableRandom.cs의 현재 구현과 동일).
	/// slot 인자는 무시하고 라이브러리와 같은 방식으로 스레드 ID에서 슬롯을 고른다.
	/// </summary>
	private static long PartitionedTick(int slot)
	{
		_ = slot;
		int s = Environment.CurrentManagedThreadId & SlotMask;
		ref long cell = ref _tickCells[s * CellStride];

		long timeSlotted = ((_tickBase + Elapsed100ns()) & ~(long)SlotMask) | (uint)s;

		long captured, next;
		do
		{
			captured = Interlocked.Read(ref cell);
			next = Math.Max(timeSlotted, captured + SlotCount);
		}
		while (Interlocked.CompareExchange(ref cell, next, captured) != captured);

		return next;
	}

	/// <summary>검토 대상 제안. 스레드마다 0에서 시작하므로 tick이 스레드 간에 충돌한다(측정 전용).</summary>
	private static long ThreadLocalProposalTick()
	{
		TickBox box = _tlBox.Value!;
		return Interlocked.Increment(ref box.Value);
	}

	// ── 벤치마크 ───────────────────────────────────────────────────────────────

	[Benchmark(Baseline = true, OperationsPerInvoke = TotalOps)]
	public void Empty() => RunAll(Mode.Empty);

	[Benchmark(OperationsPerInvoke = TotalOps)]
	public void TimestampOnly() => RunAll(Mode.TimestampOnly);

	[Benchmark(OperationsPerInvoke = TotalOps)]
	public void CasLoop() => RunAll(Mode.CasLoop);

	[Benchmark(OperationsPerInvoke = TotalOps)]
	public void CasLoopVolatileRead() => RunAll(Mode.CasLoopVolatileRead);

	[Benchmark(OperationsPerInvoke = TotalOps)]
	public void CasHoistedTimestamp() => RunAll(Mode.CasHoistedTimestamp);

	[Benchmark(OperationsPerInvoke = TotalOps)]
	public void IncrementOnly() => RunAll(Mode.IncrementOnly);

	[Benchmark(OperationsPerInvoke = TotalOps)]
	public void Partitioned() => RunAll(Mode.Partitioned);

	[Benchmark(OperationsPerInvoke = TotalOps)]
	public void ThreadLocalProposal() => RunAll(Mode.ThreadLocalProposal);

	[Benchmark(OperationsPerInvoke = TotalOps)]
	public void RealLibraryCall() => RunAll(Mode.RealLibraryCall);

	[Benchmark(OperationsPerInvoke = TotalOps)]
	public void NextInt32Full() => RunAll(Mode.NextInt32Full);

	[Benchmark(OperationsPerInvoke = TotalOps)]
	public void NextInt32WithHoistedTick() => RunAll(Mode.NextInt32WithHoistedTick);

	[Benchmark(OperationsPerInvoke = TotalOps)]
	public void NextInt32WithPartitionedTick() => RunAll(Mode.NextInt32WithPartitionedTick);
}
