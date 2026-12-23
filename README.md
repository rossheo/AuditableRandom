## AuditableRandom

`AuditableRandom` — ChaCha20 기반 **감사 가능(재현 가능) 난수 생성기**와 그 벤치마크.

각 난수 추출은 고유한 `tick`을 함께 산출하며, `(seed, userId, tick)` 세 값만 있으면
키스트림 블록을 **바이트 단위로 동일하게 재현**할 수 있다. 추첨·배정처럼 사후에 "정말 공정했는지"를
검증해야 하는 곳에서, 결과를 감사 로그로 남겼다가 그대로 다시 계산해 대조할 수 있다.

### 특징
- **재현성**: 비밀 seed + `userId` + 발급 `tick` → 동일 keystream. 감사 로그로 추첨 결과를 사후 검증.
  셔플을 포함해 tick을 발급하는 **모든 추출 경로**가 재현 가능하며, 각 경로에 `out tick` 오버로드가 있다.
  외부 감사자가 독립 구현으로 재현하기 위한 전체 명세는
  [docs/AUDIT.md](https://github.com/rossheo/AuditableRandom/blob/main/docs/AUDIT.md) 참조.
- **암호학적 품질**: RFC 8439 ChaCha20(20 라운드) keystream. 표준 적합성은 §2.3.2·Appendix A.1
  테스트 벡터와, 스펙에서 직접 옮긴 스칼라 참조 구현과의 차등 비교(counter 경계 + 랜덤 입력)로 검증.
  분포 균등성은 카이제곱 검정으로 검증.
- **편향 없는 범위 추출**: Lemire multiply-shift 거부 표본추출로 modulo bias 제거 — 모든 결과값이 동일 확률.
  일반 경로는 곱셈 1회뿐이라 나눗셈 기반 방식보다 빠르다.
- **SIMD 최적화**: 블록 함수는 `Vector128<uint>` 기반이며, 회전 16/8비트는 바이트 셔플 1연산으로 처리.
- **스레드 안전 + 확장성**: 정적 메서드는 동시 호출에 안전하다. `tick` 발급은 원자적이면서,
  전역 카운터 하나가 아니라 64개 슬롯 카운터로 분할되어 있어 슬롯 수까지는 거의 선형으로 확장된다.
  동시 실행 스레드가 64개를 넘으면 일부가 슬롯을 공유해 그 카운터에서 직렬화된다.
- **tick ≈ 대략적 타임스탬프**: tick은 **시각 기준값**(프로세스 시작 시각(UTC) + 경과분, `DateTime.Ticks`
  100ns 단위)과 발급마다 무조건 오르는 **슬롯 카운터** 중 큰 쪽이다. 그래서 추출 시각을 대략 역산할 수
  있지만 정밀한 시각원은 아니다 — 하위 6비트가 슬롯 번호라 실제보다 최대 6.4µs 이르고, 추출이 몰리면
  슬롯 카운터가 시각 기준값을 앞질러 실제보다 상한 없이 늦어진다.
- **tick 순서**: tick은 프로세스 전역에서 **유일**하지만, 대소가 발급 순서와 일치하는 것은
  **같은 스레드 안에서만**이다. 스레드가 다르면 tick만으로 어느 추출이 먼저였는지 판단할 수 없다.
  재현과 `resumeAfterTick`은 tick 값 자체와 최댓값만 쓰므로 영향이 없다.

### 빠른 시작

```csharp
using System.Security.Cryptography;
using Witness;

// 1) 프로세스 시작 시 단 한 번, 32바이트 seed를 등록한다.
//    실행마다 새 seed를 만들고, 나중에 재현할 수 있도록 식별자와 함께 비밀 저장소에 보관한다.
byte[] seed = RandomNumberGenerator.GetBytes(32);
AuditableRandom.Initialize(seed);

// 2) 난수 추출 — tick을 함께 받아 (userId, tick)을 감사 로그에 저장한다.
Int32 dice = AuditableRandom.NextInt32("user-123", 1, 7, out Int64 tick); // [1, 7)
// → dice와 (userId="user-123", tick)을 저장.

// 3) 사후 재현(감사) — 저장해 둔 (seed, userId, tick)과 같은 인자로 값을 다시 계산해 대조한다.
Int32 replayed = AuditReplay.NextInt32(seed, "user-123", tick, 1, 7);
// → replayed == dice. 메서드 이름과 범위 인자는 추출할 때와 똑같이 넘긴다.

// 원시 keystream 블록이 필요하면 블록 단위로 재현한다(seed를 넘기는 재현은 모두 Initialize와 무관하게 동작).
byte[] block = AuditableRandom.GetBlockChaCha20(oldSeed, "user-123", tick);
```

> `Initialize`는 프로세스 수명 동안 **한 번만** 성공한다(이중 호출 시 예외). seed는 정확히 32바이트여야 한다.
>
> **동시에 실행되는 인스턴스마다 seed가 달라야 한다.** tick은 프로세스 안에서만 유일하므로, 같은 seed를 쓰는
> 서버 여러 대는 같은 tick을 발급해 결과가 그대로 겹칠 수 있다. 감사 로그에는 어느 seed(인스턴스)로
> 추출했는지도 함께 기록한다. (아래 "재시작 간 nonce 유일성 보장" 참조.)
>
> **저장해 둔 seed를 재시작 후 다시 쓰려면 `Initialize(seed)`만으로는 안전하지 않다.** 시계가 정상이어도
> 이전 실행의 결과가 그대로 반복될 수 있다. 실행마다 새 seed를 쓰거나 `resumeAfterTick`을 넘긴다.

### API 요약

| 메서드 | 설명 |
|---|---|
| `Initialize(seed[, resumeAfterTick])` | 32바이트 seed 등록(프로세스당 1회). `byte[]`/`ReadOnlySpan<byte>` 모두 지원 |
| `IsInitialized` | seed 등록 여부(속성). 전역 seed 경로는 등록 후에만 쓸 수 있다 |
| `NextInt32(...)` / `NextInt64(...)` | 부호 있는 정수 `[0, max)` 또는 `[min, max)` |
| `NextInt32(...)` / `NextInt64(...)` (전 범위) | 부호 있는 정수 전 범위 `[T.MinValue, T.MaxValue]` — **음수를 반환한다**(아래 "`System.Random`에서 이식할 때" 참조) |
| `NextUInt32(...)` / `NextUInt64(...)` | 부호 없는 정수 `[0, max)` 또는 `[min, max)` |
| `NextUInt32(...)` / `NextUInt64(...)` (전 범위) | 부호 없는 정수 전 범위 `[0, 2ⁿ−1]` |
| `NextDouble(...)` / `NextSingle(...)` | `[0, 1)` 부동소수(각각 53비트 / 24비트 — 해당 타입이 반올림 없이 담을 수 있는 최대 해상도) |
| `Hits([userId,] numerator, denominator[, out tick])` | 확률 `numerator/denominator`로 명중(당첨) 여부. `NextInt32(denominator) < numerator`로 판정 |
| `Hits([userId,] probability[, out tick])` | 확률 `probability`(`[0,1]`)로 명중 여부. `NextDouble() < probability`로 판정. 정확한 유리수 확률은 정수 오버로드 권장(`0.3`은 이진 부동소수로 정확히 표현 불가) |
| `Shuffle([userId,] collection[, out tick])` | Fisher-Yates 셔플. 원소 수와 무관하게 tick을 정확히 하나 소비한다 |
| `Shuffle([seed,] userId, tick, collection)` | 저장된 tick으로 순열 재현(seed 생략 시 등록된 seed 사용) |
| `AuditReplay.Next*/Hits(seed, userId, tick[, 범위])` | 저장된 tick으로 **값**을 재현. 이름과 범위 인자가 추출 메서드와 같다 |
| `GetBlockChaCha20(...)` | 64바이트 keystream 블록 생성/재현 |
| `Fill(...)` | 임의 길이 keystream 생성/재현(64바이트 블록마다 counter+1, RFC 8439 방식) |

`collection`은 `IList<T>` / `Span<T>` / `T[]`를 받는다(제자리 셔플).

정수·부동소수 메서드와 `Shuffle`은 모두 다음 오버로드를 공유한다.
- `userId` 생략(빈 사용자) / `userId` 지정 — `userId`는 결과를 사용자에 바인딩한다.
  xxHash3(userId) 64비트를 쪼개 **상위 32비트는 nonce 뒤쪽 4바이트, 하위 32비트는 ChaCha20 초기 counter**로 쓴다
  (정확한 레이아웃은 [docs/AUDIT.md](https://github.com/rossheo/AuditableRandom/blob/main/docs/AUDIT.md) §2.2).
  userId는 UTF-16 코드 단위 그대로 해싱되므로 감사 로그에 **정규화 없이 원본 그대로** 저장해야 한다.
  짝이 맞지 않는 서로게이트가 든 userId는 저장 중 치환되어 재현이 깨지므로 생성 경로에서
  `ArgumentException`으로 거부한다(재현 경로는 받아들인다).
- `out Int64 tick` 생략 / 지정 — 감사 로그 저장용 tick을 받는다.

```csharp
AuditableRandom.NextDouble();                          // 빈 userId, tick 버림
AuditableRandom.NextDouble(out Int64 tick);            // 빈 userId, tick 받음
AuditableRandom.NextInt32(1, 7);                       // [1,7), 빈 userId
AuditableRandom.NextInt32("user-1", 1, 7, out Int64 tick); // [1,7), userId + tick
AuditableRandom.NextUInt64("user-1", 1000UL);          // [0,1000)
AuditableRandom.Hits("user-1", 3000, 10000);           // 30.00% 명중 여부(bool)

// 셔플: tick 하나를 소비하며, 그 tick으로 순열을 그대로 재현한다.
List<Int32> items = Enumerable.Range(0, 100).ToList();
AuditableRandom.Shuffle("user-1", items, out Int64 shuffleTick);   // 생성 — shuffleTick을 저장
List<Int32> audit = Enumerable.Range(0, 100).ToList();             // 생성 당시와 같은 시작 순서
AuditableRandom.Shuffle("user-1", shuffleTick, audit);             // 재현 — items와 동일한 순열
```

### `System.Random`에서 이식할 때

인자 없는 전 범위 오버로드는 **`System.Random`과 반환 범위가 다르다.**

| `System.Random` | 대응하는 `AuditableRandom` | 차이 |
|---|---|---|
| `Next()` → `[0, Int32.MaxValue)` | `NextInt32()` → `[Int32.MinValue, Int32.MaxValue]` | **음수를 반환한다** |
| `NextInt64()` → `[0, Int64.MaxValue)` | `NextInt64()` → `[Int64.MinValue, Int64.MaxValue]` | **음수를 반환한다** |

`NextInt64()`는 **이름과 시그니처가 완전히 같아 컴파일 오류 없이 동작만 달라진다.**
`Next()`는 이름이 달라 컴파일러가 한 번 걸러주지만, `Next` → `NextInt32`로 기계적으로 치환하면
마찬가지로 조용히 음수가 섞인다.

음이 아닌 값이 필요하면 상한을 명시한다.

```csharp
random.Next();                              // [0, Int32.MaxValue)
AuditableRandom.NextInt32(Int32.MaxValue);  // 동일한 범위
AuditableRandom.NextInt32();                // ✗ [Int32.MinValue, Int32.MaxValue] — 음수 포함

random.NextInt64();                         // [0, Int64.MaxValue)
AuditableRandom.NextInt64(Int64.MaxValue);  // 동일한 범위
AuditableRandom.NextInt64();                // ✗ 이름이 같지만 음수를 반환한다
```

`NextDouble` / `NextSingle` / `Shuffle` 및 상한·범위를 명시하는 오버로드는 `System.Random`과 시맨틱이 같다.

### 재시작 간 nonce 유일성 보장

`(seed, nonce)` 묶음을 재사용하지 않아야 한다. nonce에는 `tick`이 들어간다. **같은 seed를 재사용하면서
재시작**하면 다음 두 경우에 tick이 겹치고, 같은 `userId`의 추출은 **결과까지 그대로 반복된다.**

1. **추출이 몰렸을 때 — 시계가 정상이어도 일어난다.** tick은 추출마다 최소 6.4µs씩 오르므로, 한 슬롯(보통
   스레드 하나)에서 초당 약 15.6만 회(1 / 6.4µs)보다 빠르게 뽑으면 tick이 실제 시각을 앞지른다. 시각이 tick을
   따라잡기 전에 재시작하면 새 실행은 이미 쓴 tick 구간에서 시작한다. 실측에서는 한 스레드로 3초간 쉬지 않고
   뽑자 tick이 약 1분 46초 앞섰고, 곧바로 재시작한 뒤의 10만 회가 모두 이전 실행과 같은 tick·같은 결과였다.
2. **system clock이 뒤로 갔을 때.**

막는 방법은 두 가지다.

- **실행마다 새 seed를 쓴다(권장).** seed가 다르면 tick이 겹쳐도 문제가 없고, 비정상 종료와 다중 인스턴스까지
  함께 해결된다. 대신 과거 seed를 모두 보관하고 감사 로그에 seed 식별자를 남겨야 한다.
- **같은 seed를 계속 쓴다면 `resumeAfterTick`을 넘긴다.** 직전 실행에서 발급한 최대 `tick`을 내구성 있게
  저장했다가 다음 시작 시 넘기면, 이후 모든 tick이 그 값을 초과하도록 보장된다.

```csharp
// 직전 실행에서 저장한 최대 tick을 넘겨 재시작 간 nonce 겹침을 막는다.
AuditableRandom.Initialize(seed, resumeAfterTick: maxIssuedTick);
```

> 효과를 보려면 **호출자(앱)** 가 발급 tick의 최댓값을 영속화했다가 재시작 시 넘겨줘야 한다.
> 라이브러리는 메커니즘만 제공한다. `0`이면 시간 기준만 사용한다.
>
> **비정상 종료에 대비한다.** 종료 시점에만 저장하면 크래시 때 최댓값을 잃는다. 추출 결과를 확정(외부 공개·커밋)하기
> 전에 그 tick 이상의 값이 저장되어 있어야 한다. 매번 저장하기 부담스러우면 상한을 미리 넉넉히 저장해 두고,
> 발급된 tick이 그 상한에 닿기 전에 더 큰 상한을 저장한다. 재시작 시에는 저장된 상한을 넘기면 된다.
>
> 멀티스레드로 추출한다면 **가장 마지막에 관측한 tick이 아니라 최댓값**을 기록해야 한다.
> tick의 대소는 같은 스레드 안에서만 발급 순서와 일치하므로, 나중에 발급된 tick이 더 작을 수 있다.
>
> 최댓값에는 **tick을 발급하는 모든 경로**를 포함해야 한다 — `Next*` / `GetBlockChaCha20` / `Fill`뿐 아니라
> `Shuffle`도 호출마다 tick을 하나 소비한다. 이들 모두 `out tick` 오버로드가 있으므로,
> 그 오버로드만 쓰면 발급된 tick을 빠짐없이 관측할 수 있다.
>
> `resumeAfterTick`은 음수이거나 `DateTime.MaxValue.Ticks`를 넘으면 `ArgumentOutOfRangeException`으로
> 거부된다. 정상 발급 tick은 프로세스 시작 시각에서 출발해 발급 1회당 64씩만 오르므로 그 상한에
> 닿지 않는다 — 초과 값은 손상된 기록으로 본다(검사가 없으면 슬롯 카운터가 오버플로해 보장이
> 조용히 무효화된다).
>
> `resumeAfterTick`은 같은 seed의 **순차** 재시작만 보호한다. 같은 seed로 **동시에** 도는 다른 프로세스와의
> tick 겹침은 막지 못하므로, 동시에 실행되는 인스턴스에는 서로 다른 seed를 등록해야 한다.

### 주의

- **리틀엔디안 전용**: 성능을 위해 ① 키·논스 적재, ② 블록 출력 기록, ③ `userId`의 UTF-16 바이트 해싱을
  모두 LE 메모리 표현에 의존해 처리한다(.NET 실행 환경은 사실상 전부 LE).
  빅엔디안에서는 조용히 다른 keystream이 나와 재현이 깨지므로, 타입 초기화 시점에
  `PlatformNotSupportedException`을 던져 명시적으로 실패한다.
- **Shuffle 재현은 시작 순서에 의존한다**: 셔플은 `(seed, userId, tick, 원소 수)`로 순열을 재현하지만
  (`Shuffle(userId, tick, collection)` 또는 과거 seed용 `Shuffle(seed, userId, tick, collection)`),
  Fisher-Yates는 **시작 배열에 순열을 적용**하는 것이라 원소를 생성 당시와 같은 순서로 넣어야 한다.
  재현 규격은 [docs/AUDIT.md](https://github.com/rossheo/AuditableRandom/blob/main/docs/AUDIT.md) §4 참조.
  원소가 1개 이하면 스왑이 없어 tick을 발급하지 않고 `0`을 돌려준다(발급된 tick은 항상 양수다).
- **빈 버퍼 `Fill`도 tick을 발급하지 않는다**: 만들 keystream이 없으므로 `Shuffle`의 no-op과 같은 규칙으로
  `out tick`이 `0`이 된다.

### 보안

ChaCha20을 직접 구현한 라이브러리로 **독립적인 외부 암호 감사를 받지 않았다.** 비밀 seed가 유일한
보안 경계이며, seed가 노출되면 `(userId, tick)`만으로 모든 출력을 재현할 수 있다. 재현은 "기록된 결과가 맞게
계산됐는지"만 증명하며, 운영자가 여러 번 뽑아 유리한 결과만 기록하는 것은 막지 못한다. 보안 모델·전제와
취약점 신고 절차는 [SECURITY.md](https://github.com/rossheo/AuditableRandom/blob/main/SECURITY.md) 참조.

## 통계 시뮬레이션: 1% 당첨과 연속 미당첨(TOP 3)

테스트 `NoWinStreakTests`는 사용자 10명에게 **당첨 확률 1%**(`Hits(userId, 1, 100)`)인 추첨을
사용자당 N회 반복하며, 각 사용자의 **연속 미당첨(streak)** 길이 상위 3개(TOP 3)를 수집한다.
명시적인 seed 경로를 쓰므로 아래 결과는 **결정론적으로 재현**된다.

```text
사용자: 10명  추첨: 100회  당첨 확률: 1% (Hits(userId, 1, 100))
----------------------------------------------------------------
user-00  당첨   1회  TOP3 연속 미당첨: [ 97,   2,   0]
user-01  당첨   6회  TOP3 연속 미당첨: [ 36,  24,  18]
user-02  당첨   1회  TOP3 연속 미당첨: [ 59,  40,   0]
user-03  당첨   1회  TOP3 연속 미당첨: [ 51,  48,   0]
user-04  당첨   0회  TOP3 연속 미당첨: [100,   0,   0]
user-05  당첨   2회  TOP3 연속 미당첨: [ 52,  39,   7]
user-06  당첨   1회  TOP3 연속 미당첨: [ 97,   2,   0]
user-07  당첨   1회  TOP3 연속 미당첨: [ 87,  12,   0]
user-08  당첨   1회  TOP3 연속 미당첨: [ 59,  40,   0]
user-09  당첨   2회  TOP3 연속 미당첨: [ 48,  37,  13]

사용자: 10명  추첨: 200회  당첨 확률: 1% (Hits(userId, 1, 100))
----------------------------------------------------------------
user-00  당첨   2회  TOP3 연속 미당첨: [ 97,  85,  16]
user-01  당첨   6회  TOP3 연속 미당첨: [136,  24,  18]
user-02  당첨   1회  TOP3 연속 미당첨: [159,  40,   0]
user-03  당첨   3회  TOP3 연속 미당첨: [139,  48,   8]
user-04  당첨   0회  TOP3 연속 미당첨: [200,   0,   0]
user-05  당첨   4회  TOP3 연속 미당첨: [ 93,  52,  44]
user-06  당첨   4회  TOP3 연속 미당첨: [145,  21,  18]
user-07  당첨   2회  TOP3 연속 미당첨: [109,  87,   2]
user-08  당첨   2회  TOP3 연속 미당첨: [139,  40,  19]
user-09  당첨   4회  TOP3 연속 미당첨: [ 84,  38,  37]

사용자: 10명  추첨: 300회  당첨 확률: 1% (Hits(userId, 1, 100))
----------------------------------------------------------------
user-00  당첨   3회  TOP3 연속 미당첨: [ 97,  92,  85]
user-01  당첨   8회  TOP3 연속 미당첨: [191,  24,  24]
user-02  당첨   2회  TOP3 연속 미당첨: [189,  69,  40]
user-03  당첨   4회  TOP3 연속 미당첨: [139,  80,  48]
user-04  당첨   1회  TOP3 연속 미당첨: [284,  15,   0]
user-05  당첨   5회  TOP3 연속 미당첨: [ 93,  68,  52]
user-06  당첨   6회  TOP3 연속 미당첨: [145,  56,  42]
user-07  당첨   3회  TOP3 연속 미당첨: [109,  87,  72]
user-08  당첨   2회  TOP3 연속 미당첨: [139, 119,  40]
user-09  당첨   4회  TOP3 연속 미당첨: [138,  84,  37]

사용자: 10명  추첨: 400회  당첨 확률: 1% (Hits(userId, 1, 100))
----------------------------------------------------------------
user-00  당첨   4회  TOP3 연속 미당첨: [159,  97,  85]
user-01  당첨   9회  TOP3 연속 미당첨: [191,  98,  24]
user-02  당첨   3회  TOP3 연속 미당첨: [189, 110,  58]
user-03  당첨   6회  TOP3 연속 미당첨: [139,  90,  83]
user-04  당첨   3회  TOP3 연속 미당첨: [284,  69,  39]
user-05  당첨   5회  TOP3 연속 미당첨: [131,  93,  68]
user-06  당첨  10회  TOP3 연속 미당첨: [145,  59,  51]
user-07  당첨   4회  TOP3 연속 미당첨: [121, 109,  87]
user-08  당첨   4회  TOP3 연속 미당첨: [143, 139,  65]
user-09  당첨   4회  TOP3 연속 미당첨: [238,  84,  37]

사용자: 10명  추첨: 100,000회  당첨 확률: 1% (Hits(userId, 1, 100))
----------------------------------------------------------------
user-00  당첨 1048회  TOP3 연속 미당첨: [697, 642, 633]
user-01  당첨 1003회  TOP3 연속 미당첨: [991, 972, 676]
user-02  당첨  993회  TOP3 연속 미당첨: [906, 570, 564]
user-03  당첨  988회  TOP3 연속 미당첨: [718, 710, 707]
user-04  당첨 1027회  TOP3 연속 미당첨: [666, 633, 613]
user-05  당첨  989회  TOP3 연속 미당첨: [661, 644, 624]
user-06  당첨 1011회  TOP3 연속 미당첨: [819, 625, 562]
user-07  당첨 1021회  TOP3 연속 미당첨: [606, 548, 523]
user-08  당첨 1049회  TOP3 연속 미당첨: [517, 498, 466]
user-09  당첨  957회  TOP3 연속 미당첨: [680, 611, 603]
```

### 왜 "100번 추첨하면 1번 당첨"이 안 되나

"당첨 확률 1% = 100번에 1번 당첨"이라는 직관은 **틀린 전제**다. 1%는 한 번의 추첨이 가지는
확률일 뿐이고, 추첨은 **서로 독립**이라 과거 미당첨이 다음 당첨 확률을 높이지 않는다(도박사의 오류).
따라서 N회 동안 **한 번도 당첨되지 않을 확률**이 0이 아니다.

매 추첨의 미당첨 확률은 `1 - 0.01 = 0.99`이고, N회 모두 미당첨일 확률은 독립이므로 곱으로:

```
P(N회 동안 0회 당첨) = 0.99^N
```

| 추첨 수 N | 기대 당첨 수 (N × 0.01) | P(0회 당첨) = 0.99ᴺ | 10명 중 0회 기대 인원 |
|---:|---:|---:|---:|
| 100 | 1.0 | **36.6%** | 약 3.7명 |
| 200 | 2.0 | **13.4%** | 약 1.3명 |
| 300 | 3.0 | **4.9%** | 약 0.5명 |
| 400 | 4.0 | **1.8%** | 약 0.2명 |

- **기댓값 ≠ 보장**: N=100일 때 기대 당첨 수는 1.0이지만, 이는 평균일 뿐이다. 실제로는
  `P(최소 1회 당첨) = 1 - 0.99¹⁰⁰ ≈ 63.4%`, 즉 **약 36.6%는 100번을 뽑고도 0회 당첨**이다.
  위 표의 "0회 기대 인원"이 N이 커질수록 줄어드는 것이, 실측에서 0회 당첨 사용자(user-04)가
  100·200회에 나타나고 300회부터 사라지는 흐름과 일치한다. 반대로 user-04의 최장 연속
  미당첨 284회처럼, 한 번 당첨된 뒤에도 긴 미당첨 구간은 얼마든지 나온다.
- **표본이 커지면 1%로 수렴**: 같은 테스트의 100,000회 실행에서는 사용자별 당첨이 약 1,000회
  (합계 1.01%)로, 확률 자체는 정확히 1%다. 소표본에서 0회가 보이는 건 RNG의 불공정이 아니라
  **이항분포의 자연스러운 분산**이다.

> 모든 사용자가 N회 안에 **반드시 1회 이상 당첨**되게 하려면 이는 난수로 만들 수 없고,
> 연속 미당첨 횟수를 세어 임계값에서 강제 당첨시키는 **천장(pity) 시스템**을 별도 설계로 얹어야 한다.

## 빌드 / 배포

배포용 빌드는 **Release 구성**으로 한다. Release 빌드는 `GeneratePackageOnBuild` 설정에 따라
`.nupkg`와 심볼 패키지 `.snupkg`를 `AuditableRandom/bin/Release/`에 **자동 생성**한다(별도 `dotnet pack` 불필요).

```
dotnet build -c Release
```

> 게시 전 변경사항을 **커밋·푸시**해야 SourceLink가 가리키는 커밋과 패키지에 담긴 소스가 일치한다.
> 버전은 `version.json`의 `major`와 HEAD 커밋 기준 값(커밋 연·월(UTC), 그달 커밋수)으로 자동 결정된다.

> 패키징할 때 `PackageValidationBaselineVersion`에 적힌 공개 버전과 API 호환성을 비교한다. 게시한 뒤에는
> [CHANGELOG.md](https://github.com/rossheo/AuditableRandom/blob/main/CHANGELOG.md)의 "미배포"를 그 버전으로 바꾸고 기준 버전도 올린다.

## 벤치마크

```
dotnet run --project Benchmarks -c Release
```

`System.Random`·`RandomNumberGenerator`와 대비한 주요 API의 처리량을 측정한다.

부가 벤치마크는 `--filter`로 고른다.

`ShuffleIntrinsicBenchmarks`는 ChaCha20 블록 함수의 셔플을 `Vector128.Shuffle`로 할 때와
`ShuffleNative`로 할 때를 비교한다(x86-64에서는 JIT이 이미 단일 명령으로 접어 차이가 없음을
확인했다. ARM64는 코드 생성이 달라 재측정할 가치가 있다).

```
dotnet run --project Benchmarks -c Release -- --filter *ShuffleIntrinsic*
```

`TickContentionBenchmarks`는 tick 발급의 멀티스레드 경합을 1~32스레드에서 측정한다. 총 연산 수를
스레드 수와 무관하게 고정해 리포트의 Mean이 곧 연산 1회당 ns가 되므로, 스레드가 늘 때 이 값이
줄어드는지(확장) 커지는지(경합)를 바로 읽을 수 있다. 현재 구현(슬롯 분할)과 함께 그 이전 단계였던
전역 CAS 카운터 변형들을 기준선으로 남겨 두어, 각 단계가 얼마를 벌었는지 한 표에서 비교된다.

```
dotnet run --project Benchmarks -c Release -- --filter *TickContention*
```
