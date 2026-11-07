using System.Buffers.Binary;
using System.IO.Hashing;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Witness;

namespace Witness.Tests;

/// <summary>
/// RFC 8439 §2.1~2.3의 의사코드를 그대로 옮긴 스칼라 참조 구현.
/// 최적화를 일절 하지 않아 스펙과 1:1로 대조할 수 있으며, SIMD 본체(BlockCore)와
/// 공유하는 코드가 없으므로 두 구현이 일치하면 SIMD 변환이 옳다는 독립적 증거가 된다.
/// </summary>
internal static class Rfc8439Reference
{
	private static UInt32 Rotl(UInt32 v, Int32 n) => (v << n) | (v >> (32 - n));

	/// <summary>RFC 8439 §2.1 QUARTERROUND(a, b, c, d).</summary>
	private static void QuarterRound(UInt32[] x, Int32 a, Int32 b, Int32 c, Int32 d)
	{
		unchecked
		{
			x[a] += x[b]; x[d] ^= x[a]; x[d] = Rotl(x[d], 16);
			x[c] += x[d]; x[b] ^= x[c]; x[b] = Rotl(x[b], 12);
			x[a] += x[b]; x[d] ^= x[a]; x[d] = Rotl(x[d], 8);
			x[c] += x[d]; x[b] ^= x[c]; x[b] = Rotl(x[b], 7);
		}
	}

	/// <summary>RFC 8439 §2.3 ChaCha20 블록 함수.</summary>
	public static byte[] Block(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, UInt32 counter)
	{
		// §2.3: 상수 4워드 + 키 8워드(LE) + counter 1워드 + nonce 3워드(LE).
		UInt32[] state = new UInt32[16];
		state[0] = 0x61707865; // "expa"
		state[1] = 0x3320646e; // "nd 3"
		state[2] = 0x79622d32; // "2-by"
		state[3] = 0x6b206574; // "te k"
		for (Int32 i = 0; i < 8; i++)
			state[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(i * 4, 4));
		state[12] = counter;
		for (Int32 i = 0; i < 3; i++)
			state[13 + i] = BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(i * 4, 4));

		UInt32[] x = (UInt32[])state.Clone();

		// §2.3.1 inner block × 10 (= 20 라운드). 컬럼 4회 + 대각 4회.
		for (Int32 i = 0; i < 10; i++)
		{
			QuarterRound(x, 0, 4, 8, 12);
			QuarterRound(x, 1, 5, 9, 13);
			QuarterRound(x, 2, 6, 10, 14);
			QuarterRound(x, 3, 7, 11, 15);
			QuarterRound(x, 0, 5, 10, 15);
			QuarterRound(x, 1, 6, 11, 12);
			QuarterRound(x, 2, 7, 8, 13);
			QuarterRound(x, 3, 4, 9, 14);
		}

		// 원본 상태를 더하고 워드마다 리틀엔디안으로 직렬화한다.
		byte[] output = new byte[64];
		for (Int32 i = 0; i < 16; i++)
			BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(i * 4, 4), unchecked(x[i] + state[i]));
		return output;
	}

	/// <summary>RFC 8439 §2.4: 블록마다 counter를 1씩 올려 임의 길이 keystream을 만든다.</summary>
	public static byte[] Keystream(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, UInt32 counter, Int32 length)
	{
		byte[] output = new byte[length];
		for (Int32 offset = 0; offset < length; offset += 64)
		{
			byte[] block = Block(key, nonce, unchecked(counter + (UInt32)(offset / 64)));
			Int32 take = Math.Min(64, length - offset);
			block.AsSpan(0, take).CopyTo(output.AsSpan(offset, take));
		}
		return output;
	}
}

/// <summary>counter 랩 경계를 공개 API로 검증하기 위한 픽스처.</summary>
internal static class CounterWrapFixture
{
	/// <summary>
	/// xxHash3(UTF-16) 하위 32비트가 <c>0xFFFFFFF5</c>라, 시작 counter에서 11블록 뒤에 2^32 랩이 일어난다.
	/// 하위 32비트는 해시에 의해 정해지므로 원하는 값을 직접 넣을 수 없어, 오프라인 탐색으로 찾은 값이다
	/// (<c>"counter-wrap-" + i</c> 중 하위 32비트 ≥ <c>0xFFFFFFF0</c>인 첫 i).
	/// </summary>
	public const string UserId = "counter-wrap-5659844511";
}

/// <summary>
/// SIMD 구현이 RFC 8439와 어긋나지 않는지 스칼라 참조 구현과 차등 비교한다.
/// 공개된 KAT 하나(§2.3.2)는 특정 (key, nonce, counter) 한 점만 고정하므로,
/// counter 경계·랜덤 입력 전반에서 두 구현이 일치하는지까지 확인해야
/// 대각화나 바이트 셔플 마스크의 미묘한 오류를 배제할 수 있다.
/// 순수 함수 경로라 Initialize() 없이 독립 실행된다.
/// </summary>
public class ChaCha20ReferenceTests
{
	[Fact]
	public void Simd_MatchesScalarReference_AcrossCounterBoundaries()
	{
		byte[] key = new byte[32];
		byte[] nonce = new byte[12];

		// counter 경계: 0(RFC A.1의 시작값), 1(§2.4 암호화 시작값), 2^32-1(랩 직전), 랩 직후.
		UInt32[] counters = [0u, 1u, 2u, UInt32.MaxValue - 1, UInt32.MaxValue];

		foreach (UInt32 counter in counters)
		{
			byte[] actual = new byte[64];
			AuditableRandom.ChaCha20Block(key, nonce, counter, actual);
			Assert.Equal(
				Convert.ToHexString(Rfc8439Reference.Block(key, nonce, counter)),
				Convert.ToHexString(actual));
		}
	}

	/// <summary>
	/// RFC 8439 Appendix A.1의 추가 KAT. §2.3.2 벡터는 counter=1만 고정하므로
	/// counter=0(A.1 #1)과 키가 전부 0인 경계를 별도로 못박는다.
	/// </summary>
	[Fact]
	public void Rfc8439_AppendixA1_BlockFunction_Kats()
	{
		byte[] zeroKey = new byte[32];
		byte[] zeroNonce = new byte[12];
		byte[] block = new byte[64];

		// A.1 Test Vector #1: key/nonce 전부 0, counter = 0
		AuditableRandom.ChaCha20Block(zeroKey, zeroNonce, 0, block);
		Assert.Equal(
			"76B8E0ADA0F13D90405D6AE55386BD28" +
			"BDD219B8A08DED1AA836EFCC8B770DC7" +
			"DA41597C5157488D7724E03FB8D84A37" +
			"6A43B8F41518A11CC387B669B2EE6586",
			Convert.ToHexString(block));

		// A.1 Test Vector #2: 동일 key/nonce, counter = 1
		AuditableRandom.ChaCha20Block(zeroKey, zeroNonce, 1, block);
		Assert.Equal(
			"9F07E7BE5551387A98BA977C732D080D" +
			"CB0F29A048E3656912C6533E32EE7AED" +
			"29B721769CE64E43D57133B074D839D5" +
			"31ED1F28510AFB45ACE10A1F4B794D6F",
			Convert.ToHexString(block));
	}

	[Fact]
	public void Simd_MatchesScalarReference_OnRandomInputs()
	{
		// 결정론적 입력이라 실패 시 그대로 재현된다.
		Random rng = new(20260805);
		byte[] key = new byte[32];
		byte[] nonce = new byte[12];
		byte[] actual = new byte[64];

		for (Int32 i = 0; i < 256; i++)
		{
			rng.NextBytes(key);
			rng.NextBytes(nonce);
			UInt32 counter = unchecked((UInt32)rng.Next(Int32.MinValue, Int32.MaxValue));

			AuditableRandom.ChaCha20Block(key, nonce, counter, actual);
			Assert.Equal(
				Convert.ToHexString(Rfc8439Reference.Block(key, nonce, counter)),
				Convert.ToHexString(actual));
		}
	}

	/// <summary>
	/// 키/논스의 각 바이트가 출력에 실제로 반영되는지 확인한다.
	/// 워드 적재 순서나 lane 배치가 어긋나면(예: keyLow/keyHigh 교환) 차등 비교만으로는
	/// 두 구현이 함께 틀릴 수 없지만, 단일 비트 변화가 출력을 바꾸는지까지 보면 적재 자체가 고정된다.
	/// </summary>
	[Fact]
	public void EveryKeyAndNonceByte_AffectsOutput()
	{
		byte[] key = new byte[32];
		byte[] nonce = new byte[12];
		byte[] baseline = new byte[64];
		AuditableRandom.ChaCha20Block(key, nonce, 0, baseline);

		byte[] mutated = new byte[64];
		for (Int32 i = 0; i < key.Length; i++)
		{
			key[i] = 0x01;
			AuditableRandom.ChaCha20Block(key, nonce, 0, mutated);
			Assert.False(baseline.AsSpan().SequenceEqual(mutated), $"key[{i}]가 출력에 반영되지 않는다");
			key[i] = 0x00;
		}

		for (Int32 i = 0; i < nonce.Length; i++)
		{
			nonce[i] = 0x01;
			AuditableRandom.ChaCha20Block(key, nonce, 0, mutated);
			Assert.False(baseline.AsSpan().SequenceEqual(mutated), $"nonce[{i}]가 출력에 반영되지 않는다");
			nonce[i] = 0x00;
		}
	}

	/// <summary>
	/// Fill의 멀티블록 keystream이 RFC 8439 §2.4 구성(블록마다 counter+1)과 일치하는지,
	/// nonce·counter 유도(AUDIT.md §2.2)까지 포함해 확인한다.
	/// 기존 FillTests는 Fill끼리의 자기 일관성만 보므로 counter 증가 규칙이 틀려도 통과한다.
	/// </summary>
	[Fact]
	public void Fill_MatchesRfc8439KeystreamConstruction()
	{
		byte[] seed = new byte[32];
		RandomNumberGenerator.Fill(seed);
		const string UserId = "fill-conformance-user";
		const Int64 Tick = 0x0123456789ABCDEFL;

		// AUDIT.md §2.2: nonce = tick(BE) ‖ hash64 상위 32비트(BE), counter = hash64 하위 32비트.
		UInt64 hash = XxHash3.HashToUInt64(MemoryMarshal.AsBytes(UserId.AsSpan()));
		byte[] nonce = new byte[12];
		BinaryPrimitives.WriteInt64BigEndian(nonce.AsSpan(0, 8), Tick);
		BinaryPrimitives.WriteUInt32BigEndian(nonce.AsSpan(8, 4), (UInt32)(hash >> 32));
		UInt32 counter = (UInt32)hash;

		// 64바이트 미만 꼬리를 포함하도록 블록 경계에 걸치지 않는 길이를 쓴다.
		const Int32 Length = 64 * 5 + 23;
		byte[] actual = new byte[Length];
		AuditableRandom.Fill(seed, UserId, Tick, actual);

		Assert.Equal(
			Convert.ToHexString(Rfc8439Reference.Keystream(seed, nonce, counter, Length)),
			Convert.ToHexString(actual));
	}

	/// <summary>
	/// 시작 counter가 2^32 직전인 userId로, 멀티블록 keystream이 counter 랩을 건널 때의 동작을 고정한다
	/// (AUDIT.md §2.4). 랩하면 <b>같은 nonce</b>로 counter 0부터 이어지며, nonce로 올림하지 않는다.
	/// 외부 라이브러리 중에는 올림하거나 예외를 던지는 것이 있어, 이 동작이 바뀌면 감사 재현 안내가 틀려진다.
	/// </summary>
	[Fact]
	public void Fill_CrossingCounterWrap_ContinuesAtZeroWithSameNonce()
	{
		byte[] seed = new byte[32];
		RandomNumberGenerator.Fill(seed);
		const Int64 Tick = 0x0123456789ABCDEFL;
		string userId = CounterWrapFixture.UserId;

		UInt64 hash = XxHash3.HashToUInt64(MemoryMarshal.AsBytes(userId.AsSpan()));
		UInt32 counter = (UInt32)hash;
		Int32 blocksBeforeWrap = (Int32)(0x1_0000_0000UL - counter);
		Assert.InRange(blocksBeforeWrap, 1, 16); // 픽스처 전제: 아래 길이 안에서 반드시 랩한다.

		byte[] nonce = new byte[12];
		BinaryPrimitives.WriteInt64BigEndian(nonce.AsSpan(0, 8), Tick);
		BinaryPrimitives.WriteUInt32BigEndian(nonce.AsSpan(8, 4), (UInt32)(hash >> 32));

		const Int32 Length = 64 * 24 + 23;
		byte[] actual = new byte[Length];
		AuditableRandom.Fill(seed, userId, Tick, actual);

		Assert.Equal(
			Convert.ToHexString(Rfc8439Reference.Keystream(seed, nonce, counter, Length)),
			Convert.ToHexString(actual));
		// 랩 직후 블록이 (같은 nonce, counter 0)의 블록임을 명시적으로 못박는다.
		Assert.Equal(
			Convert.ToHexString(Rfc8439Reference.Block(seed, nonce, 0)),
			Convert.ToHexString(actual.AsSpan(blocksBeforeWrap * 64, 64)));
	}

	/// <summary>단일 블록 경로(GetBlockChaCha20)의 nonce·counter 유도도 같은 방식으로 고정한다.</summary>
	[Fact]
	public void GetBlock_MatchesRfc8439BlockFunction()
	{
		byte[] seed = new byte[32];
		RandomNumberGenerator.Fill(seed);
		const string UserId = "block-conformance-user";
		const Int64 Tick = 987_654_321L;

		UInt64 hash = XxHash3.HashToUInt64(MemoryMarshal.AsBytes(UserId.AsSpan()));
		byte[] nonce = new byte[12];
		BinaryPrimitives.WriteInt64BigEndian(nonce.AsSpan(0, 8), Tick);
		BinaryPrimitives.WriteUInt32BigEndian(nonce.AsSpan(8, 4), (UInt32)(hash >> 32));

		Assert.Equal(
			Convert.ToHexString(Rfc8439Reference.Block(seed, nonce, (UInt32)hash)),
			Convert.ToHexString(AuditableRandom.GetBlockChaCha20(seed, UserId, Tick)));
	}
}
