using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Columns;
using BenchmarkDotNet.Configs;
using BenchmarkDotNet.Exporters;
using BenchmarkDotNet.Jobs;
using BenchmarkDotNet.Loggers;
using BenchmarkDotNet.Toolchains.InProcess.Emit;

namespace Benchmarks;

/// <summary>
/// ChaCha20 블록 함수의 lane/바이트 셔플을 <see cref="Vector128.Shuffle{T}(Vector128{T}, Vector128{T})"/>로
/// 할 때와 <c>ShuffleNative</c>로 할 때의 처리량을 비교한다.
/// <para>
/// Shuffle은 범위를 벗어난 인덱스에 대해 0을 내도록 의미가 정의되어 있어, 인덱스가 상수로 접히지 않으면
/// 추가 마스킹이 붙을 수 있다. ShuffleNative는 그 보장을 포기하고 플랫폼 명령(PSHUFD/PSHUFB, TBL)에
/// 직접 대응한다. 여기 인덱스는 전부 컴파일 타임 상수이자 범위 내라 두 의미가 동일하므로,
/// 차이가 난다면 순수하게 코드 생성 차이다.
/// </para>
/// 두 구현은 셔플 호출을 제외하면 완전히 동일한 라이브러리 BlockCore의 사본이다.
/// </summary>
[Config(typeof(InProcessConfig))]
public class ShuffleIntrinsicBenchmarks
{
    private sealed class InProcessConfig : ManualConfig
    {
        public InProcessConfig()
        {
            AddJob(Job.MediumRun.WithToolchain(InProcessEmitToolchain.Instance));
            AddColumnProvider(DefaultColumnProviders.Instance);
            AddLogger(ConsoleLogger.Default);
            AddExporter(MarkdownExporter.Default);
        }
    }

    private readonly byte[] _key = new byte[32];
    private readonly byte[] _nonce = new byte[12];
    private readonly byte[] _destination = new byte[64];
    private Vector128<uint> _keyLow;
    private Vector128<uint> _keyHigh;

    [GlobalSetup]
    public void Setup()
    {
        for (int i = 0; i < _key.Length; i++)
            _key[i] = (byte)i;
        for (int i = 0; i < _nonce.Length; i++)
            _nonce[i] = (byte)(0x40 + i);

        _keyLow = Vector128.Create<byte>(_key.AsSpan(0, 16)).AsUInt32();
        _keyHigh = Vector128.Create<byte>(_key.AsSpan(16, 16)).AsUInt32();

        // 두 구현이 실제로 같은 결과를 내는지 확인하고 시작한다(비교가 의미를 가지려면 필수).
        byte[] a = new byte[64];
        byte[] b = new byte[64];
        BlockCoreShuffle(_keyLow, _keyHigh, 1, _nonce, a);
        BlockCoreShuffleNative(_keyLow, _keyHigh, 1, _nonce, b);
        if (!a.AsSpan().SequenceEqual(b))
            throw new InvalidOperationException("두 셔플 구현의 출력이 다르다 — 벤치마크가 무의미하다.");
    }

    [Benchmark(Baseline = true)]
    public void Shuffle() => BlockCoreShuffle(_keyLow, _keyHigh, 1, _nonce, _destination);

    [Benchmark]
    public void ShuffleNative() => BlockCoreShuffleNative(_keyLow, _keyHigh, 1, _nonce, _destination);

    // ── 라이브러리 BlockCore 사본 (Vector128.Shuffle) ──────────────────────────

    private static void BlockCoreShuffle(Vector128<uint> keyLow, Vector128<uint> keyHigh, uint counter,
        ReadOnlySpan<byte> nonce, Span<byte> destination)
    {
        Vector128<uint> shuf1 = Vector128.Create(1u, 2u, 3u, 0u);
        Vector128<uint> shuf2 = Vector128.Create(2u, 3u, 0u, 1u);
        Vector128<uint> shuf3 = Vector128.Create(3u, 0u, 1u, 2u);

        Vector128<byte> rot16 = Vector128.Create((byte)2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
        Vector128<byte> rot8 = Vector128.Create((byte)3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);

        Vector128<uint> a0 = Vector128.Create(0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u);
        Vector128<uint> b0 = keyLow;
        Vector128<uint> c0 = keyHigh;
        Vector128<uint> d0 = Vector128.Create(
            counter,
            BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(0, 4)),
            BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(4, 4)),
            BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(8, 4)));

        Vector128<uint> a = a0, b = b0, c = c0, d = d0;

        for (int i = 0; i < 10; i++)
        {
            a += b; d = Vector128.Shuffle((d ^ a).AsByte(), rot16).AsUInt32();
            c += d; b = RotateLeft(b ^ c, 12);
            a += b; d = Vector128.Shuffle((d ^ a).AsByte(), rot8).AsUInt32();
            c += d; b = RotateLeft(b ^ c, 7);

            b = Vector128.Shuffle(b, shuf1);
            c = Vector128.Shuffle(c, shuf2);
            d = Vector128.Shuffle(d, shuf3);

            a += b; d = Vector128.Shuffle((d ^ a).AsByte(), rot16).AsUInt32();
            c += d; b = RotateLeft(b ^ c, 12);
            a += b; d = Vector128.Shuffle((d ^ a).AsByte(), rot8).AsUInt32();
            c += d; b = RotateLeft(b ^ c, 7);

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

    // ── 동일 사본 (Vector128.ShuffleNative) ───────────────────────────────────

    private static void BlockCoreShuffleNative(Vector128<uint> keyLow, Vector128<uint> keyHigh, uint counter,
        ReadOnlySpan<byte> nonce, Span<byte> destination)
    {
        Vector128<uint> shuf1 = Vector128.Create(1u, 2u, 3u, 0u);
        Vector128<uint> shuf2 = Vector128.Create(2u, 3u, 0u, 1u);
        Vector128<uint> shuf3 = Vector128.Create(3u, 0u, 1u, 2u);

        Vector128<byte> rot16 = Vector128.Create((byte)2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
        Vector128<byte> rot8 = Vector128.Create((byte)3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);

        Vector128<uint> a0 = Vector128.Create(0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u);
        Vector128<uint> b0 = keyLow;
        Vector128<uint> c0 = keyHigh;
        Vector128<uint> d0 = Vector128.Create(
            counter,
            BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(0, 4)),
            BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(4, 4)),
            BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(8, 4)));

        Vector128<uint> a = a0, b = b0, c = c0, d = d0;

        for (int i = 0; i < 10; i++)
        {
            a += b; d = Vector128.ShuffleNative((d ^ a).AsByte(), rot16).AsUInt32();
            c += d; b = RotateLeft(b ^ c, 12);
            a += b; d = Vector128.ShuffleNative((d ^ a).AsByte(), rot8).AsUInt32();
            c += d; b = RotateLeft(b ^ c, 7);

            b = Vector128.ShuffleNative(b, shuf1);
            c = Vector128.ShuffleNative(c, shuf2);
            d = Vector128.ShuffleNative(d, shuf3);

            a += b; d = Vector128.ShuffleNative((d ^ a).AsByte(), rot16).AsUInt32();
            c += d; b = RotateLeft(b ^ c, 12);
            a += b; d = Vector128.ShuffleNative((d ^ a).AsByte(), rot8).AsUInt32();
            c += d; b = RotateLeft(b ^ c, 7);

            b = Vector128.ShuffleNative(b, shuf3);
            c = Vector128.ShuffleNative(c, shuf2);
            d = Vector128.ShuffleNative(d, shuf1);
        }

        a += a0; b += b0; c += c0; d += d0;

        a.AsByte().CopyTo(destination[..16]);
        b.AsByte().CopyTo(destination.Slice(16, 16));
        c.AsByte().CopyTo(destination.Slice(32, 16));
        d.AsByte().CopyTo(destination.Slice(48, 16));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<uint> RotateLeft(Vector128<uint> v, int n) =>
        Vector128.ShiftLeft(v, n) | Vector128.ShiftRightLogical(v, 32 - n);
}
