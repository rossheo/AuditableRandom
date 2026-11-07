# AuditableRandom 감사 재현 명세

이 문서는 `AuditableRandom`이 산출한 난수 값을 **외부 감사자가 독립적으로 재현**하기 위한 완전한 명세다.
.NET이나 이 라이브러리 없이도, 아래 절차를 다른 언어로 구현하면 동일한 값을 얻을 수 있다.

## 1. 감사 로그에 기록해야 하는 것

| 항목 | 설명 |
|---|---|
| `seed` | 32바이트 ChaCha20 키. **비밀값**이므로 감사 로그가 아닌 안전한 별도 저장소에 보관한다. |
| seed 식별자 | 어느 seed로 추출했는지. 동시에 실행되는 인스턴스는 seed가 서로 달라야 하므로(아래 참고) 인스턴스·seed 교체 단위로 기록한다. |
| `userId` | 추출에 사용한 사용자 식별자 문자열 원본. 빈 문자열(`""`)일 수 있다. **정규화(NFC/NFD 등)·대소문자 변환 없이** 코드 단위 그대로 저장한다(§2.1). |
| `tick` | 추출 시 `out Int64 tick`으로 받은 값. 추출마다 프로세스 전역에서 고유하다. |
| 추출 종류와 인자 | 어떤 메서드를 어떤 범위로 호출했는지 (예: `NextInt32(userId, 1000)`). 값 유도에 필요하다. |
| (Fill만) 길이 | `Fill`로 생성한 keystream의 바이트 길이. |
| (Shuffle만) 원소 수 | 셔플한 컬렉션의 원소 수 `n`. 순열 재현에 필요하다. |

> tick은 프로세스 시작 시각(UTC)의 `DateTime.Ticks`(100ns 단위)를 기준으로 한 값이라
> 추출 시각을 **대략** 역산할 수 있지만, 정밀한 시각원으로 쓸 수는 없다.
>
> - 역산값은 실제 추출 시각보다 최대 **6.4µs 이르다**. 하위 6비트가 발급 슬롯 번호로 예약되어
>   시각부가 절삭되기 때문이다.
> - 반대로 추출이 몰리면 역산값이 실제보다 **상한 없이 늦어진다**. tick은 **시각 기준값**
>   (프로세스 시작 시각 + 경과분)과 발급마다 무조건 오르는 슬롯 카운터 중 **큰 쪽**인데,
>   추출이 몰리면 카운터가 시각 기준값을 앞질러 달리고 tick이 그 카운터를 따라가기 때문이다.
> - tick의 대소는 **같은 스레드 안에서만** 발급 순서와 일치한다. 스레드가 다르면 tick만으로
>   어느 추출이 먼저였는지 판단할 수 없다.
>
> 재현 절차(§2, §3)는 tick 값 자체만 쓰므로 위 어느 것에도 영향받지 않는다.

> tick은 **한 프로세스 안에서만** 유일하다. 같은 seed를 쓰는 프로세스 둘이 동시에 돌면 같은 tick이 나올 수
> 있으므로, 동시에 실행되는 인스턴스는 서로 다른 seed를 써야 하고 감사 로그의 `(seed 식별자, tick)`이
> 추출 하나를 가리킨다.

## 2. keystream 블록 재현

하나의 추출은 64바이트 ChaCha20 keystream 블록 하나에서 유도된다. 블록은 다음과 같이 만든다.

### 2.1 userId 해시

```
hash64 = XxHash3-64( userId의 UTF-16 리틀엔디안 바이트 )
```

- 인코딩 변환 없이 .NET 문자열의 메모리 표현(UTF-16 LE) 그대로를 해싱한다.
  예: `"AB"` → 바이트 `41 00 42 00`.
- 정규화하지 않는다. `"é"`(U+00E9)와 `"é"`(NFD)은 서로 다른 해시가 된다.
- UTF-8로 저장된 로그에서 재현할 때는 UTF-16으로 디코딩한 뒤 해싱한다. 생성 경로는 짝이 맞지 않는
  서로게이트가 든 userId를 거부하므로, 올바른 UTF-8 ↔ UTF-16 변환은 항상 원래 코드 단위를 복원한다.
- 빈 문자열은 빈 입력의 xxHash3-64 값(`0x2D06800538D394C2`)이 된다.

### 2.2 nonce와 counter 구성

RFC 8439 ChaCha20의 12바이트 nonce와 32비트 초기 counter를 다음과 같이 채운다.

```
nonce[0..8)  = tick   (Int64, big-endian)
nonce[8..12) = hash64의 상위 32비트 (big-endian)
counter      = hash64의 하위 32비트
```

### 2.3 블록 생성

```
block = ChaCha20_Block(key = seed, nonce, counter)   // RFC 8439 §2.3, 64바이트
```

블록 함수 자체는 RFC 8439와 **완전히 동일하다**(20라운드, 상수 `expand 32-byte k`, 키·논스 리틀엔디안 적재,
출력 리틀엔디안 직렬화). 구현은 §2.3.2와 Appendix A.1 테스트 벡터, 그리고 스펙에서 직접 옮긴
스칼라 참조 구현과의 차등 비교로 검증되어 있다(`ChaCha20BlockTests`, `ChaCha20ReferenceTests`).
라이브러리로 직접 재현하려면 `AuditableRandom.GetBlockChaCha20(seed, userId, tick)`을 호출한다.

> **다른 ChaCha20 라이브러리로 재현할 때: 초기 counter를 지정할 수 있어야 한다.**
> RFC 8439 §2.4의 스트림 암호 구성은 counter를 0이나 1에서 시작하지만, 이 라이브러리는
> §2.2에서 정한 대로 **userId 해시의 하위 32비트**를 초기 counter로 쓴다. 블록 함수(§2.3)의 정당한 사용이지만,
> counter를 고정값으로만 두는 API로는 재현할 수 없다. 임의 초기 counter를 받는 API를 써야 한다.
>
> | 라이브러리 | 초기 counter 지정 방법 |
> |---|---|
> | libsodium | `crypto_stream_chacha20_ietf_xor_ic(...)`의 `ic` 인자 (IETF 변형: 12바이트 nonce) |
> | OpenSSL `EVP_chacha20` | 16바이트 IV = counter(4바이트 **리틀엔디안**) ‖ nonce(12바이트) |
> | Python `cryptography` | 16바이트 nonce = counter(4바이트 리틀엔디안) ‖ nonce(12바이트) |
> | Go `x/crypto/chacha20` | `NewUnauthenticatedCipher` 후 `SetCounter(...)` |
>
> keystream만 필요하므로 평문에 0을 XOR하거나(암호화 API만 있는 경우) keystream 생성 API를 쓴다.

### 2.4 임의 길이(Fill)의 멀티블록

`Fill`로 생성한 keystream은 블록마다 counter를 1씩 증가시킨다(RFC 8439 표준 방식).

```
output[ 0.. 64) = ChaCha20_Block(seed, nonce, counter)
output[64..128) = ChaCha20_Block(seed, nonce, counter + 1)
...
```

마지막 블록은 필요한 길이만큼만 잘라 쓴다. 따라서 생성 당시보다 짧은 길이로 재현하면 동일한 접두(prefix)를 얻는다.
라이브러리로는 `AuditableRandom.Fill(seed, userId, tick, destination)`을 호출한다.

**counter는 32비트로 랩한다.** `counter + k`는 2³²를 법으로 계산하며, 2³² − 1 다음 블록은 **같은 nonce로
counter 0**이다. nonce로 올림(carry)하지 않는다. 한 번의 호출이 쓰는 블록 수는 2³²보다 훨씬 적으므로
랩을 건너도 블록끼리 겹치지 않는다.

> **다른 ChaCha20 라이브러리로 재현할 때: 랩을 건너는 호출은 둘로 나눠야 한다.**
> 시작 counter가 userId 해시에서 오므로, 블록을 B개 쓰는 호출은 약 (B − 1) / 2³²의 확률로 랩을 건넌다
> (예: 1 MiB `Fill`은 약 4 × 10⁻⁶). 이때 주요 라이브러리는 이 명세와 다르게 동작한다.
>
> | 라이브러리 | counter가 2³²를 넘을 때 |
> |---|---|
> | Go `x/crypto/chacha20` | `panic("chacha20: counter overflow")` |
> | OpenSSL `EVP_chacha20`(Python `cryptography` 포함) | nonce 첫 워드(`counter[1]`)로 올림 → 다른 keystream |
> | libsodium(참조 구현) | nonce 첫 워드(`j13`)로 올림 → 다른 keystream |
>
> 따라서 `counter + (블록 수) > 2³²`이면 ① 시작 counter부터 counter 2³² − 1까지, ② 같은 nonce로
> counter 0부터 나머지를 각각 생성해 이어 붙인다. 이 라이브러리의 `Fill`·`GetBlockChaCha20`로 재현할 때는
> 신경 쓸 필요가 없다.

## 3. 값 유도 (Lemire)

블록에서 최종 값을 만드는 규칙. **저장된 tick의 블록에는 항상 수락되는 워드가 존재한다**
(생성 시 한 블록의 모든 워드가 거부되면 새 tick으로 재시도하고, 최종 성공한 tick만 반환하기 때문).

### 3.1 Lemire multiply-shift 거부표본추출

`raw`(N비트 부호 없는 정수)를 `[0, range)`로 편향 없이 사상한다. N은 32 또는 64.

```
product   = raw * range            // 2N비트 곱
low       = product의 하위 N비트
value     = product의 상위 N비트   // = product >> N
threshold = 2^N mod range

raw 수락 ⇔ low ≥ threshold        // 거부되면 블록의 다음 워드로 진행
```

### 3.2 메서드별 규칙

| 메서드 | 워드 읽기 | 유도 |
|---|---|---|
| `NextUInt32(userId, max)` / `NextInt32(userId, max)` | 블록을 앞에서부터 4바이트 **big-endian** 워드 16개로 스캔 | 첫 번째 수락 워드에 Lemire(N=32, range=max) 적용 |
| `NextUInt64(userId, max)` / `NextInt64(userId, max)` | 블록을 앞에서부터 8바이트 **big-endian** 워드 8개로 스캔 | 첫 번째 수락 워드에 Lemire(N=64, range=max) 적용 |
| `NextUInt32(userId)` / `NextInt32(userId)` (전 범위) | 앞 4바이트 **big-endian** → `raw`(UInt32) | 거부·축소 없음. `UInt32`는 `raw` 그대로, `Int32`는 `unchecked((int)raw)`(2의 보수 재해석) |
| `NextUInt64(userId)` / `NextInt64(userId)` (전 범위) | 앞 8바이트 **big-endian** → `raw`(UInt64) | 거부·축소 없음. `UInt64`는 `raw` 그대로, `Int64`는 `unchecked((long)raw)`(2의 보수 재해석) |
| `NextDouble(userId)` | 앞 8바이트 big-endian → `raw` | `(raw >> 11) × 2⁻⁵³` |
| `NextSingle(userId)` | 앞 4바이트 big-endian → `raw` | `(raw >> 8) × 2⁻²⁴` |
| `Hits(userId, numerator, denominator)` | `NextInt32(userId, denominator)`와 동일 | 뽑힌 값이 `numerator` 미만이면 명중(`true`). 명중 확률은 정확히 `numerator/denominator` |
| `Hits(userId, probability)` (부동소수) | `NextDouble(userId)`와 동일(앞 8바이트) | 뽑힌 값이 `probability` 미만이면 명중(`true`). 거부 없이 직접 재현 |
| `[min, max)` 범위 오버로드 | 위와 동일 | `range = max − min`으로 뽑은 값에 `min`을 더한다 |
| `Shuffle` | §4 참조 | 셔플 전체가 tick 하나에서 유도되며 `(seed, userId, tick, n)`으로 순열을 재현한다 |

> **부동소수 유도는 반올림이 없다.** `raw >> 11`은 `[0, 2⁵³)`, `raw >> 8`은 `[0, 2²⁴)` 정수이고
> 각각 `double`(유효자릿수 53)·`float`(24)로 정확히 변환된다. 곱하는 `2⁻⁵³`·`2⁻²⁴`은 2의 거듭제곱이라
> 지수만 바꾼다. 따라서 IEEE 754를 따르는 어떤 언어로 구현해도 **비트 단위로 동일한 값**이 나온다.
> 다른 언어로 재현할 때 정수 시프트 결과를 부동소수로 변환한 뒤 2의 거듭제곱을 곱하는 순서를 지키면 된다
> (나눗셈이나 더 넓은 폭을 거쳐 좁히면 값이 달라질 수 있다).

### 3.3 참조 구현 (C#)

```csharp
// NextInt32(userId, max)로 뽑힌 값을 (seed, userId, tick)에서 재현한다.
static int Reproduce(byte[] seed, string userId, long tick, uint max)
{
    byte[] block = AuditableRandom.GetBlockChaCha20(seed, userId, tick);
    for (int i = 0; i <= 64 - 4; i += 4)
    {
        uint raw = BinaryPrimitives.ReadUInt32BigEndian(block.AsSpan(i, 4));
        ulong product = (ulong)raw * max;
        uint low = (uint)product;
        if (low >= max || low >= unchecked(0u - max) % max) // low >= (2^32 mod max)
            return (int)(product >> 32);
    }
    throw new InvalidDataException("저장된 tick의 블록에는 항상 수락 워드가 있어야 한다.");
}
```

## 4. Shuffle 순열 재현

`Shuffle`은 **tick 하나**만 소비하고, 그 tick으로 만든 keystream을 Fisher-Yates에 순서대로 소비한다.
`(seed, userId, tick, 원소 수 n)`만 있으면 순열이 완전히 결정된다.

### 4.1 keystream

§2와 동일하게 nonce와 시작 counter를 만든 뒤, 워드가 모자랄 때마다 §2.4처럼 counter를 1씩 증가시켜
다음 64바이트 블록을 잇는다.

```
nonce[0..8)  = tick (Int64, big-endian)
nonce[8..12) = hash64(userId)의 상위 32비트 (big-endian)
counter_k    = hash64(userId)의 하위 32비트 + k     // k = 0, 1, 2, ... (32비트 랩, §2.4 참조)
block_k      = ChaCha20_Block(seed, nonce, counter_k)
```

워드는 각 블록을 앞에서부터 4바이트 **big-endian** 16개로 읽는다. 블록 경계를 넘는 워드는 없다
(64는 4로 나누어떨어지고, 블록은 항상 워드 경계에서 소진된다).

### 4.2 순열

```
for i = n-1 down to 1:
    j = 다음 워드들에 Lemire(N=32, range=i+1)를 적용해 처음 수락된 값   // §3.1
    swap(a[i], a[j])
```

거부된 워드는 버리고 다음 워드로 진행한다. 워드 스트림은 스왑 사이에 이어지며(한 블록을 여러 스왑이
나눠 쓴다), 새 블록으로 넘어가도 tick은 바뀌지 않는다.

> `n ≤ 1`이면 스왑이 없어 tick을 발급하지 않는다. 이때 `out Int64 tick`은 `0`이며, 감사 로그에
> 기록할 것도 재현할 것도 없다(발급된 tick은 항상 양수다).

라이브러리로는 `AuditableRandom.Shuffle(userId, collection, out tick)`으로 생성하고,
재현에는 다음 오버로드를 쓴다(`collection`은 `IList<T>` / `Span<T>` / `T[]`).

| 용도 | 호출 |
|---|---|
| 현재 등록된 seed로 재현 | `AuditableRandom.Shuffle(userId, tick, collection)` |
| 과거 seed로 재현(Initialize 불필요) | `AuditableRandom.Shuffle(seed, userId, tick, collection)` |

원소는 **생성 당시와 같은 순서**로 넣어야 한다. Fisher-Yates는 시작 배열에 순열을 적용하는 것이라,
시작 순서가 다르면 같은 keystream이라도 결과가 달라진다.
