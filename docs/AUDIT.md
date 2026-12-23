# AuditableRandom 감사 재현 명세

이 문서는 `AuditableRandom`이 산출한 난수 값을 **외부 감사자가 독립적으로 재현**하기 위한 완전한 명세다.
.NET이나 이 라이브러리 없이도, 아래 절차를 다른 언어로 구현하면 동일한 값을 얻을 수 있다.

## 1. 감사 로그에 기록해야 하는 것

| 항목 | 설명 |
|---|---|
| `seed` | 32바이트 ChaCha20 키. **비밀값**이므로 감사 로그가 아닌 안전한 별도 저장소에 보관한다. |
| seed 식별자 | 어느 seed로 추출했는지. 동시에 실행되는 인스턴스는 seed가 서로 달라야 하므로(아래 참고) 인스턴스·seed 교체 단위로 기록한다. |
| `userId` | 추출에 사용한 사용자 식별자 문자열 원본. 빈 문자열(`""`)일 수 있다. **정규화(NFC/NFD 등)·대소문자 변환 없이** 코드 단위 그대로 저장한다(§2.1). |
| 패키지 버전 | 추출에 사용한 `AuditableRandom` 버전. 유도식이 버전에 따라 다른 경우가 있다(§6). |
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
> 추출 하나를 가리킨다. 같은 seed로 **재시작**한 경우에도 보호 조치가 없으면 겹칠 수 있다(README
> "재시작 간 nonce 유일성 보장"). 로그에 같은 `(seed 식별자, tick)`이 두 번 나오면 keystream이 재사용된 것이다.

> **재현이 증명하는 것과 아닌 것.** 재현은 기록된 결과가 기록된 입력에서 올바르게 계산됐음을 증명한다. 기록되지 않은
> 추출이 있었는지는 알 수 없다. tick 사이의 간격은 정상 동작에서도 생기므로 누락의 증거가 되지 않는다. 보완 절차는
> SECURITY.md를 참고한다.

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

라이브러리로는 `AuditReplay.NextInt32(seed, userId, tick, max)`처럼 추출 메서드와 같은 이름의 재현 메서드를 호출한다.
아래는 라이브러리의 유도 코드에 의존하지 않고 직접 구현하는 예다.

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

## 5. 고정 정답값 (테스트 벡터)

독립 구현이 이 명세를 제대로 따르는지 확인하기 위한 값이다. 이 라이브러리와 코드를 공유하지 않는 구현
(OpenSSL ChaCha20 + 스펙대로 옮긴 xxHash3)으로 계산했으며, `GoldenVectorTests`가 라이브러리의 출력과 대조한다.
**이 값이 달라지는 변경은 과거 감사 로그의 재현을 깨뜨린다.**

`seed`는 모두 `000102…1E1F`(0부터 31까지의 바이트)다. 테스트 전용이므로 실제로 쓰지 말 것.

| # | `userId` | `tick` | hash64 (§2.1) |
|---:|---|---|---|
| 1 | (빈 문자열) | 639000000000000896 | `2D06800538D394C2` |
| 2 | `가` | 639000000000000704 | `421A683716A1EC00` |
| 3 | `user-1` | 639000000000000000 | `30BF4C0119F37F17` |
| 4 | `user-123` | 639000000000002240 | `6CE0E915A7836DCC` |
| 5 | `사용자-😀` | 639000000000000320 | `9403C44DA0031AFD` |
| 6 | `counter-wrap-5659844511` | 639000000000001408 | `548CA187FFFFFFF5` |

첫 keystream 블록(64바이트, §2.3):

```
1: CE119D57B58A324318752E0DBAC632E30A2BB1766F8BD36E07FC2891CFCE5F7F05D5FDB93894EB52E7097225638735079252485A7787361A566A1306A1242E93
2: 148723A617B1429068E88C1DE4F9B2C301D594030621357319D7BE0B93865606566D2478A0935F4BA7930D3DF02034F12E856F3BA3FA1304ED7DBA1E949E1BA6
3: B03E01ABD7BB9D1D6D53B132F93A0AF06EF54DD40C51A4FCB3142851A5BC2076E5842FD54EF0B4A56D0BF2A87CC4A396AAFFE3B4BAEE27CEF8C3B1D9BD0C956A
4: D117F5138791F80F79A0AA7D79B1EA6D3F65A0C84F0EBA2AB241EBAEE4A9935B4CA154A5F570604A2ABDD24EB0AFEFF5E7C264CD221FDB00BDE0A68B37A59C0E
5: 4FB34F901D981E2ACCD09CC7BFECD5795265FA4106EEFDB9C140689EF0F67487E60F951C068444925820A4CAD24506DD9E39508ECACC2F1543F41C93C3518BB8
6: 2D8F37B841B5F5EE539AAA0C4D08DDCAB28B84EF3303503B9F8C38EEC0708D2AB6BD971FE7EF836E11DBD303A93A588EC6914EF8B038348F9B3C5D93E17DE9FC
```

값 유도(§3). A = 2³¹ + 1, B = 2⁶³ + 1이다. 약 절반의 워드가 거부되는 범위이고, 모든 벡터에서 첫 워드가 거부되도록
tick을 골랐으므로 거부 후 다음 워드로 넘어가는 규칙까지 확인된다.

| # | `NextUInt32(6)` | `NextUInt32(A)` | `NextUInt64(10¹²)` | `NextUInt64(B)` | `NextDouble` × 2⁵³ | `NextSingle` × 2²⁴ |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 4 | 205166342 | 804956277764 | 881182732844210545 | 7250401585180998 | 13504925 |
| 2 | 0 | 880035342 | 80187061357 | 3779723017282443617 | 722260839298600 | 1345315 |
| 3 | 4 | 2090665336 | 688446144536 | 6451991581730672699 | 6200971600000883 | 11550209 |
| 4 | 4 | 1020286270 | 816771809833 | 4382096165376161078 | 7356826436825663 | 13703157 |
| 5 | 1 | 691207456 | 311329815563 | 2968713420477005532 | 2804209682723587 | 5223247 |
| 6 | 1 | 427927581 | 177966577992 | 5748313273426003605 | 1602980428658366 | 2985783 |

`[0, 1, …, 9]`를 `Shuffle`한 결과(§4):

```
1: 1, 3, 4, 9, 2, 7, 5, 0, 6, 8
2: 2, 7, 1, 4, 5, 8, 6, 3, 9, 0
3: 4, 8, 1, 5, 0, 2, 9, 3, 7, 6
4: 9, 0, 6, 2, 5, 1, 7, 3, 4, 8
5: 4, 7, 2, 9, 0, 8, 5, 6, 1, 3
6: 5, 9, 3, 6, 0, 4, 7, 8, 2, 1
```

멀티블록 확인용 SHA-256. `Fill`은 1000바이트 출력의 해시, `Shuffle`은 `[0, …, 999]`를 섞은 뒤 각 원소를
4바이트 big-endian으로 이어 붙인 4000바이트의 해시다. 6번은 도중에 counter가 2³² 랩을 건넌다(§2.4).

```
1 Fill:    0BCCB6A0929EDB4BB9DB21619B43812FDC9C9F76F7169634CBFB548F6CDD47C5
1 Shuffle: C6FADEE5258EE6EF6D2E739E38CC07DA6E4695CB53A47778BF4C67003C6E50BA
2 Fill:    31FB8FB2786EA36F9C4EAABF4D6A203773754E7D75C3E1D18BDDC20AF090EE1D
2 Shuffle: D972EBA23F2C416AB28071F98E68008797164A674BFAED0213B06B208B6FE095
3 Fill:    7E7A830E7C49739DA5A73D50436F386AFB7BAA09786F1E83A0A2048310847FA1
3 Shuffle: FE4F2725432495A34EE5EA654736A248EDA66785EF153F8064987B14E214F3A8
4 Fill:    D62B38C436765538111C174696B1D44C72978C99791B6F9F1331D5B52954E003
4 Shuffle: 5F106EDF0A7E6DAAF60A6B3AC25AA44740EE90D18F1B0C23A496667BF0A3C195
5 Fill:    6D32D6A333CFC1323F0596D3FBB13D0007A690FDF7008D518B76B6D222329C24
5 Shuffle: E336F89D1C1918AA5C41F108269F61FA88C1D1CB6BA265B100950289BE1D74DD
6 Fill:    77E0E38241E931FCD33B06210193E2B5693B6887EB75080C600ACB22C470E876
6 Shuffle: 070289E484A6C10F2537F4BD03DEC3AEC8C128664206EEBFC279C215C4A68BC0
```

## 6. 버전별 명세 차이

감사 로그에 추출 당시의 **패키지 버전**이 있어야 어느 규칙으로 재현할지 알 수 있다.

| 패키지 버전 | 차이 |
|---|---|
| 1.2606.10 ~ 1.2607.1 | `NextSingle`이 `(raw >> 9) × 2⁻²³`이다. 1.2608.1부터는 §3.2의 `(raw >> 8) × 2⁻²⁴`이며, 약 절반의 추출에서 값이 2⁻²⁴만큼 다르다. |
| 1.2606.10 ~ 1.2608.2 | `Shuffle`이 블록마다 새 tick을 쓰면서 tick을 돌려주지 않아 **재현할 수 없다.** §4는 1.2608.3부터 적용된다. |

이전 버전의 `NextSingle` 로그는 `GetBlockChaCha20(seed, userId, tick)`으로 블록을 얻은 뒤 앞 4바이트(big-endian)에
위의 옛 식을 적용해 재현한다. 정수·`NextDouble`·`Hits`의 유도식은 모든 공개 버전에서 같다.
