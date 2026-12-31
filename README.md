# Bifrost

[![CI](https://github.com/yggdrasil-iiot/bifrost/actions/workflows/ci.yml/badge.svg)](https://github.com/yggdrasil-iiot/bifrost/actions/workflows/ci.yml)
![Java](https://img.shields.io/badge/Java-17-orange?logo=openjdk&logoColor=white)
![Build](https://img.shields.io/badge/build-Maven%20multi--module-blue)
![Tests](https://img.shields.io/badge/tests-1501-brightgreen)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache_2.0-blue.svg)](LICENSE)

**[Yggdrasil](https://github.com/yggdrasil-iiot) IIoT 스파인(spine)의 거버넌스 코어 — OT 거버넌스 경계의 "IAM"**

Bifrost는 *OT/IT 경계를 넘을 수 있는 대상*을 결정한다. 설비 모델, 공정 사양(process spec), 런타임 명령, 버전 활성화 중 어느 것도 **거버넌스를 거치고, fail-closed로 보호되며, 출처(provenance) 검증을 마친 계약** 형태가 아니면 공장 현장이나 통합 네임스페이스(unified namespace)에 도달할 수 없다. 거버넌스 규칙은 두 단계에서 강제한다. **배포 전**(잘못된 변경을 병합 전에 거부하는 CLI 게이트)과 **런타임 엣지**(OPC-UA 쓰기 경계에서 잘못된 명령이나 잘못된 활성화를 거부하는 Heimdall)다.

**여기서 시작한다.** 이 저장소에서 제시하는 네 가지 주장은 다음 순서로 확인하면 된다.

| | |
|---|---|
| **[docs/INTEGRATION.md](docs/INTEGRATION.md)** | 이미 운영 중인 시스템(MES, SCADA, 히스토리안(historian), Kepware, OT 방화벽)이 이 시스템과 연동되는 지점을 구간별로 정리했다. 모든 경계, 프로토콜, 연결 개시 주체, 실제 Sparkplug 토픽을 담고 있다. "내 MES 위에 놓이는가, 아래에 놓이는가?"라는 포함 관계 질문에는 어느 쪽도 아니라는 점을 보여 주며 답한다. |
| **[docs/ENTERPRISE.md](docs/ENTERPRISE.md)** | 이 시스템을 엔터프라이즈 환경에 도입할 때 따져야 할 열네 개 축을 정리하고, 각 항목에 *구현됨(built) · 부분 구현(partial) · 보류(deferred) · 미해결(open) · 실측(measured)* 상태를 표시했다. 현재 14개 축 중 구현됨 5, 부분 구현 7, 보류 2이며 미해결은 없다. **구현됨(built)** 항목에는 이를 입증하는 게이트 이름이, **보류(deferred)** 항목에는 구현을 강제할 트리거 조건이 적혀 있다. 원장 증가량, 검증 비용, 대규모 감사는 실측했으며, 사용할 수 없는 결과가 나온 실측치도 조용히 빼지 않고 실패로 보고한다. |
| **[docs/ADOPTION.md](docs/ADOPTION.md)** | **이미 가동 중인** 공장에 이 시스템을 도입할 수 있는 순서를 다룬다. 관측 전용(observe-only) 0단계와 그 뒤의 여섯 단계(1~6)로 나뉘며, 각 단계의 종료 기준과 중단 기준, 그리고 무위험 상태가 끝나는 단계를 명시한다. 경험이 아니라 코드의 제약 조건에서 도출한 순서이며, 문서에도 그렇게 적혀 있다. |
| **[실행 가능한 게이트](#실행-가능한-게이트)** | 아래의 모든 주장은 단위 테스트가 아니라 직접 실행할 수 있는 게이트가 뒷받침한다. 현재 게이트 스크립트는 총 26개다. **2026-11-03** 당시 있던 24개 스크립트는 모두 단일 빌드(Docker 26.1.4)에서 통과했으며 그 결과가 docs/ENTERPRISE.md에 기록되어 있다. `run-command-node-gate.sh`와 `run-endpoint-binding-gate.sh`는 그 실행 이후인 2026-11-05에 추가되었다. |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/integration-planes.dark.svg">
  <img alt="Two planes. A control plane owned by governance (a git registry) sits above a data plane holding the historian, SCADA/HMI, cloud and MES as peer subscribers, an MQTT broker, this project's Muninn and Heimdall, a vendor OPC-UA server and the PLCs. Data flows up through Muninn, commands down through Heimdall, and the vendor's model copy reaches the registry only as a file carried by hand." src="docs/diagrams/integration-planes.svg">
</picture>

파란색은 이 프로젝트가 추가하는 구성 요소다. 회색은 모두 기존에 구매한 시스템으로 교체 없이 그대로 유지되며, 다른 회색 시스템들과 대등한 피어(peer)로 동작한다. MES도 마찬가지로 히스토리안과 똑같이 구독하며, 명령을 내릴 때는 다른 시스템과 동일하게 엣지에서 다시 인가를 거친다. 점선 연결은 자동화되지 않은 구간이다. 연동 구간별 상세 내용은 [docs/INTEGRATION.md](docs/INTEGRATION.md)에 정리되어 있다.

## 거버넌스 대상

소유자와 생명주기가 서로 다른 두 개의 독립된 거버넌스 모델이 있다.

| 모델 | 답하는 질문 | 산출물 | 게이트 |
|---|---|---|---|
| **설비(Equipment)** | *무엇이 있는가* — 개별 설비의 타입 | `UdtDefinition` (AAS 정합, SemVer 적용) | `gates schema` — 호환성 (호환성을 깨는 변경 거부) |
| **공정 사양(Process spec)** | *어떻게 가동해야 하는가* — 허용 범위, 레시피, 설정값(setpoint) | `MasterSpec` + `ConformancePolicy` | `gates spec` / `gates template` — 적합성(conformance) |

Bifrost는 **공식 레지스트리(registry-of-record)**다. 모델과 사양을 받아들이고, 버전을 매기고, 봉인(seal)하며, 활성화한다. 형제 앱들은 *제안*(Mimir가 모델을 도출한다), *작성*(사람이 [Tyr (Týr)](https://github.com/yggdrasil-iiot/tyr)에서 PLC별 접근 정의와 상위 의미 체계 사이의 매핑을 작성·검토해 파일로 제출하면 `mapping` 게이트가 검증·승인·발행하며, Tyr 자체는 승인 권한을 만들지 않는다), 또는 *소비*(Muninn이 UNS에 데이터를 공급한다)만 맡는다. 권한은 Bifrost에만 남으며, 앱들은 **코드를 전혀 공유하지 않고** 거버넌스를 거친 데이터·와이어 계약으로만 연동된다. Bifrost의 권한 범위는 정의(definition)다. 정의를 받아들이고, 버전을 매기고, 봉인하고, 활성화하는 일과 그 기록까지를 관할한다. 이 정의들이 가리키는 시맨틱 사전(semantic ID가 모여 있는 곳)은 Yggdrasil 외부의 엔터프라이즈 카탈로그에 속한다. Bifrost는 그 사전을 소유하지 않으며, 사전을 참조하는 정의만 거버넌스 대상으로 다룬다. 정의에서 카탈로그 항목으로 이어지는 링크는 구현되어 있지 않다.

## 게이트 CLI (배포 전, fail-closed)

단일 `gates` jar로 동작하며 기본 거부(deny-by-default) 원칙을 따른다. 종료 코드는 `0` 통과 / `1` 거버넌스 거부 / `2` 사용법 오류다.

| 서브커맨드 | 거버넌스 대상 |
|---|---|
| `mapping validate/diff/approve/publish/status` · `recover/gc/lifecycle/catalog` | 오프라인 매핑 계약, 서명된 2인 승인(four-eyes), 불변 파일 릴리스. 운영 활성화는 포함하지 않는다([경계](docs/MAPPING-PUBLICATION.md)) |
| `schema` | UDT 스키마 호환성 (FORWARD/BACKWARD/FULL, Confluent 용어 체계) |
| `spec` | 거버넌스 대상 `ConformancePolicy` 기준 `MasterSpec` 적합성 검증 |
| `template` · `adapt-template` | **site ⊨ enterprise** 규범 거버넌스. 특정 표준에 종속되지 않음을 입증한 포트-어댑터(ports-&-adapters) 코어 (Ignition / CFIHOS / AAS adapt ≡ native) |
| `policy` | 기본 거부(deny-by-default) NCMD 명령 인가 (WebAssembly로 JVM 내부에서 평가하는 OPA/Rego 정책 형태도 지원) |
| `provenance` | 레시피 저장소의 git 고정(git-anchored) SHA-256 매니페스트. 발행자가 in-toto/SLSA 증명(attestation)으로 서명할 수 있다([docs/RECIPE-PUBLICATION.md](docs/RECIPE-PUBLICATION.md)) |
| `activate` · `active` · `activation-log` | 거버넌스 대상 **활성화(activation)** 생명주기 (아래 참조) |
| `activation verify-chain` | T4 — 활성화 원장의 위변조 탐지(tamper-evidence) |
| `identity keygen` · `identity verify-signed` | T5 — 활성화에 적용하는 암호화 신원(cryptographic identity) |
| `identity authorize` | T6 — 기본 거부 인가: 누가 리소스를 활성화하거나 승인할 수 있는지 결정 |
| `identity verify-anchored` | T7 — 외부 앵커 교차 검증 + 2인 서명 헤드(four-eyes head) (롤백 탐지 가능) |
| `identity rotate-key` | **이력을 깨뜨리지 않고** 서명 키를 교체 — 이전 키로 이미 서명한 기록은 계속 검증되지만, 새 서명에는 사용할 수 없다 |
| `activation duty-key-mint` | **비상 대응(break-glass)** 당직 키(duty key) 발급: 비상 상황 이전에 등록된 인원 두 명이 함께 발급 |
| `acl-project` · `command-log` | 명령 정책에서 도출되는 브로커 ACL 생성 · 엣지의 체인 연결 명령 기록 ([docs/COMMAND-LEDGER.md](docs/COMMAND-LEDGER.md)) |
| `tag-history` | 한 태그의 읽은 값, 쓰기 명령(거절 포함), 당시 정의를 한 시간축으로 묶고 원장에 없는 변경을 표시 ([docs/TAG-HISTORY.md](docs/TAG-HISTORY.md)) |
| `model-reconcile` | 거버넌스 모델의 **벤더 사본**을 레지스트리와 대조 — 멤버별로 불일치 항목을 특정 |
| `conduit-project` | 거버넌스 대상 콘듀잇(conduit)에서 **Huginn**이 읽는 `CommunicationPolicy` 생성 |
| `federation audit` | 멀티 사이트 — 사이트별 활성화 원장을 하나로 모아 어느 사이트에 무엇이 활성화되어 있는지 통합 조회 |

## 거버넌스 대상 활성화 생명주기

"엣지에서 어느 버전이 가동 중인가" 자체가 하나의 **거버넌스 이벤트**다. 이 이벤트 기록은 감사 추적(audit trail)에서 인증되고 부인할 수 없는 이력으로 점차 강화된다.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/activation-ladder.dark.svg">
  <img alt="The activation ladder, T3 to T7: what each tier adds on the left, what it still leaves open on the right" src="docs/diagrams/activation-ladder.svg">
</picture>

각 단계는 아래 단계에 남아 있던 허점을 막고, 여전히 남는 허점을 명시한다. 최상위 단계의 허점도 숨기지 않고 그대로 적었으며, T6은 사다리의 한 칸이 아니라 두 번째 축이라는 실제 성격 그대로 표시했다.

- **거버넌스 활성화 (T3)** — 활성화에는 **2인 승인 직무 분리(four-eyes SoD)**(별도 승인자)가 필요하다. **정확한 런타임 바이트**를 SHA-256으로 봉인해 감사 원장에 추가하며, 보호된 롤백을 지원한다. Heimdall은 기동 시 **원장의 활성 버전을 바인딩**하고 엣지에서 콘텐츠 해시를 다시 검사한다(선검증 후신뢰, verify-then-trust). 활성화되는 바이트는 발행된 레시피이며, git 커밋과 서명이 있는 경우 발행자 봉투(envelope)까지 원장 항목에 기록된다([docs/RECIPE-PUBLICATION.md#activation](docs/RECIPE-PUBLICATION.md#activation)).
- **계보 / 공식 기록 원장 (T4)** — 원장을 **해시 체인으로 연결**하므로(`LedgerChain`, 항목당 canonical-preimage SHA-256 하나), 소급 수정·삭제·순서 변경·중간 절단은 원장만 보아도 모두 탐지할 수 있다. Heimdall은 바인딩 전에 **체인이 깨져 있으면 fail-closed로 차단**한다.
- **신원 / 서명된 활성화 (T5)** — 각 활성화에 **이중 서명**(실행자 + 승인자 Ed25519, JDK 내장)을 적용하고 원장 끝부분을 **서명된 헤드**로 고정해, 단순 해시 체인만으로는 막지 못하는 전체 재체인(full-re-chain)과 끝부분 절단(tail-truncation) 허점을 닫는다. 서명은 T4의 `entryHash`를 대상으로 하므로 구조 검증은 그대로 유지되며 서명 없는 원장도 계속 유효하다. Heimdall의 `REQUIRE_SIGNED_ACTIVATION`(기본값 on, `false`/`off`/`0`으로 해제)은 `ACTIVATION_TARGET`을 설정한 경우 서명이 없거나 깨진 원장, 서명이 없는 발행물을 만나면 fail-closed로 차단한다.
- **인가 (T6)** — **기본 거부(deny-by-default)** 정책(`registry/identity/activation-policy.json`)으로 *인증된 주체(principal)에게 권한이 있는지* 판별한다. **실행자-승인자 분리(maker-checker)** 모델이며, 동일한 `(target, kind, ref)`에서 실행자는 `activate` 권한, 승인자는 `approve` 권한이 필요해 T5의 이중 서명과 1:1로 대응한다. 게이트에서 강제하고 엣지에서 재검증한다(권한 회수는 다음 바인딩부터 적용된다). 이 흐름이 authN (T5) → authZ (T6), 곧 IAM 구조다.
- **앵커링된 활성화 (T7)** — T5의 *단독 서명* 헤드에 남아 있는 마지막 허점은 **등록된 내부자의 롤백**이다. 원장을 잘라내고 더 짧은 헤드에 다시 서명하면 서명 검증을 통과해 버린다. T7은 두 가지 요소를 추가해 이 허점을 막는다. 헤드를 **2인 서명(four-eyes)** 방식으로 바꾸고(동일한 프리이미지에 등록된 별도의 공동 서명자 한 명이 추가로 서명), 교체 가능한 `AnchorStore` 접점을 사용해 원장 끝부분을 **외부 앵커 증인(external anchor witness)** — 원장이 도달한 가장 높은 `(seq, tailEntryHash)` — 과 교차 검증한다. 기본 `FileAnchorStore`는 동일 장비에 추가 전용으로 생성해 두는 기록이다(원장만 *단독*으로 다시 고정하려는 시도를 잡아낸다. 증인 기록에 더 높은 `seq`가 그대로 남아 있기 때문이다). 선택 옵션인 `GitAnchorStore`는 작업 트리가 아니라 **커밋된 git 이력**(`git show HEAD:<file>`)에서 앵커를 읽어 오므로, 보호된 원격 저장소에 커밋된 증인은 로컬 장비의 앵커까지 함께 덮어쓰는 **동반 롤백(co-rollback)**에서도 살아남는다. Heimdall의 `REQUIRE_ANCHORED_ACTIVATION`(기본값 off, `ANCHOR_STORE`/`ANCHOR_DIR`와 함께 설정)은 엣지 검증 기준을 이 단계로 끌어올리며, 바인딩 전에 롤백 / 뒤처짐(behind) / 2인 서명 누락(four-eyes-missing) 오류를 발견하면 `activation.edge.anchor-denied`로 fail-closed 차단한다.

**비상 대응(Break-glass) — 2인 승인(four-eyes)을 없애지 않고 시점만 앞당긴다.** 이 단계 구조가 보장하는 핵심이 2인 승인이지만, 03:00에 현장에 한 명만 남아 있을 때는 바로 그 조건이 라인 복구를 막는다. 따라서 등록된 인원 두 명이 비상 상황 *이전에* **당직 키(duty key)**를 발급해 두고(`gates activation duty-key-mint`), 이후에는 한 사람이 본인 키에 당직 키를 **더해** 서명하면 단독으로 활성화할 수 있다. 비상 대응 표시는 **임의로 주장하는 방식이 아니라 정책에서 도출된다**. 당직 주체에는 `break_glass_approve`만 부여하고 `approve`는 절대 부여하지 않으며, 겹치는 리소스에서 한 주체에게 두 권한을 모두 부여하는 정책은 로드 시점에 거부된다. 따라서 표시가 누락된 활성화 기록은 만들어질 수 없다. 원장 형식은 바뀐 부분이 없다. 검증기 입장에서는 보통의 서명 두 개·주체 둘·키 두 개로 이루어진 항목과 똑같기 때문에 모든 단계의 검증이 그대로 통과하고 엣지 바인딩도 정상 동작한다(`run-break-glass-gate.sh` B1–B9).

**키 교체(Key rotation) — 이전 키로 서명한 기존 기록은 계속 검증된다.** 한 주체에 등록된 키가 여러 개일 수 있다. 검증 과정에서는 *그중 어느 키로 이 항목에 서명했는지*만 확인하며, 일부러 시간 필터를 적용하지 **않는다**. 항목에는 키 ID가 없고 타임스탬프는 자체 선언(self-asserted) 값이므로 신뢰할 수 있는 시간 필터는 성립하지 않는다. 유효 기간은 검증 대신 **서명**을 제한한다. 이 구조 덕분에 키를 안전하게 퇴역시킬 수 있으며, "키 행을 삭제하지 말고 정책으로 퇴역시킨다"는 원칙이 실제로 작동한다(`gates identity rotate-key`, `run-key-rotation-gate.sh` K1–K10). **교체는 폐기(revocation)가 아니다**: 퇴역한 키로도 그 키가 서명했던 과거 기록은 계속 인증된다.

각 단계는 기존 기능에 덧붙는 방식이며 하위 호환된다. T3/T4 원장은 그대로 검증을 통과하고, 서명을 켜도 과거 이력을 다시 쓰지 않으며, authZ는 인증된(서명된) 주체에만 강제되고, 앵커링은 서명 검증 위에 엄격하게 얹힌다(`ANCHORED` ⊃ `SIGNED`).

## Heimdall — 런타임 엣지

`heimdall`은 쓰기 경계 인가기(Sparkplug **NCMD** → OPC-UA 브리지)다. 기본 거부(deny-by-default) 방식으로, 상위 계층의 인가를 신뢰하지 않고 *엣지에서* 모든 명령을 별도로 재인가한다. 명령 ACL, 적합성(conformance) 범위, 거버넌스 대상 활성 버전을 강제하며 불확실한 상황(품질 불량, 손상되거나 서명되지 않은 원장, 콘텐츠 불일치, 비인가 명령)에서는 fail-closed로 차단한다. 게이트가 연 루프를 닫는다: *관측 → 명령 → 관측*.

또한 **처리 내역을 기록한다**. 재시작 후에도 시퀀스 번호가 재사용되지 않도록 `bdSeq` 영속화에 `COMMAND_LEDGER_PATH`가 필수다. 엣지는 적용기(applier)가 설비에 접근하기 전에 체인으로 연결된 *의도(intent)* 항목을, 이후에 *결과(outcome)* 항목을 기록한다. `REQUIRE_SIGNED_COMMAND`(기본값 on, `false`/`off`/`0`으로 해제)는 모든 쓰기 명령에 검증된 서명과 요청자를 요구하고 규칙이 요청자의 주체(principal)를 강제하며, 서명이 없거나 주체가 맞지 않으면 거부한다. 자체 **인증서 수명**도 직접 확인한다 — 부팅할 때마다 남은 일수, 만료 전 경고 기간, `/healthz`의 `cert_days_remaining`을 제공한다. 만료된 전송 자격 증명이 불명확한 연결 실패로 드러나는 대신 진단 가능해야 하기 때문이다. Heimdall은 `NBIRTH`와 `NDEATH` Will을 사용하는 별도의 Sparkplug 명령 노드이며, Muninn의 데이터 엣지에는 아무것도 발행하지 않는다.

**가동 중인** 공장에 도입할 때는 `ENFORCEMENT_LOG_ONLY`를 사용한다. 엣지는 모든 판정을 내리되 아무것도 거부하지 않고, 원래 차단했을 내역만 로그로 남긴다. 이후 가동 중인 라인에 강제 적용을 한꺼번에 켜는 대신, 검토 가능한 diff 단위로 허용 목록(allowlist) 규칙을 하나씩 제거하며 강제 적용으로 전환한다. 기본값은 꺼짐이며 재시작으로 되돌릴 수 있고, `run-ncmd-runtime-gate.sh` T4/T5가 종단 간(end-to-end)으로 입증한다. 도입 절차에서 이 모드가 차지하는 위치는 **[docs/ADOPTION.md](docs/ADOPTION.md)**를, 다루지 *않는* 범위는 아래의 한계를 참고한다.

## Federation — 단일 권한, 다중 사이트

단일 라인 거버넌스는 엔터프라이즈 거버넌스가 아니다. 따라서 같은 기본 요소를 다중 사이트 토폴로지로 조합한다. 권한 주체인 **엔터프라이즈 git 레지스트리**와 **별도의 엔터프라이즈 앵커 저장소**를 두고, 각 사이트는 로컬 우선(local-first)으로 동작하는 미러 클론을 운영한다. 신원 신뢰(`authorized-keys`, `activation-policy`)는 미러와 함께 **아래로** 연합되며, 각 사이트는 **자체** 활성화 원장을 유지하고 이를 엔터프라이즈 앵커에 **위로** 앵커링한다.

`run-federation-gate.sh`는 두 사이트에서 여섯 가지 속성을 검증한다.

| | 속성 |
|---|---|
| F1 | 엔터프라이즈 템플릿이 두 사이트를 모두 제어한다 — 규칙에 맞는 사이트 특화(specialization)는 `site ⊨ enterprise`를 통과하고, 맞지 않는 경우 거부된다(exit 1) |
| F2 | 거버넌스는 `git pull`로 전파되며 사이트의 **다음 Heimdall 재시작** 시 적용된다(Heimdall은 시작할 때 정책, 적합성, 원장, 앵커를 한 번 읽는다) |
| F3 | 각 사이트는 단독으로 활성화하고 강제하며, 비인가 명령을 스스로 차단한다 |
| F4 | 사이트는 오프라인 상태에서도 서비스를 유지하고, 다시 연결되면 상태를 맞춘다(reconcile) |
| F5 | **도메인 간 롤백이 드러난다** — 사이트 내부자가 로컬 원장, head, *그리고* 앵커를 함께 롤백하더라도 탐지된다. 엔터프라이즈 앵커가 다른 신뢰 도메인에 있고 더 높은 `seq`를 입증하기 때문이다 |
| F6 | `federation audit`은 두 사이트의 원장을 모아 어느 사이트에 무엇이 활성화되어 있는지 한눈에 보여준다 |

F1/F5/F6는 순수 CLI로 항상 실행되며, F2/F3/F4는 Docker가 필요해 건너뛸 수 있다.

**솔직히 밝히며, 게이트 출력에도 그대로 명시된다:** F5의 "덮어쓸 수 없음"은 암호 기반이 아니라 **토폴로지 기반**이다. 엔터프라이즈 앵커가 사이트에서 절대 덮어쓰지 않는 저장소에 있기 때문에 성립한다. 실제 완결을 위해서는 T7과 마찬가지로 외부의 진짜 변조 방지 증인(tamper-resistant off-box witness)이 여전히 필요하다.

## 실행 가능한 게이트

거버넌스는 말로 주장하지 않고 종단 간 실행으로 입증한다. 순수 CLI 게이트는 브로커가 필요 없다. 엣지 게이트는 Docker(HiveMQ CE)와 호스트 포트 1883이 필요하며 컨테이너를 스스로 시작하고 중지한다. 게이트는 `0`으로 종료하지 않으면 통과하지 못한다 — 부분 점수는 없으며, 건너뛴 Docker 구간은 자체 출력에 드러난다.

```bash
scripts/run-schema-gate.sh                 # schema compatibility admit/reject
scripts/run-spec-gate.sh                   # MasterSpec conformance
scripts/run-template-conformance-gate.sh   # site ⊨ enterprise + 3-adapter equivalence
scripts/run-composable-conformance-gate.sh # ONE ConformancePolicy at design-time AND runtime
scripts/run-provenance-gate.sh             # git-anchored provenance manifest
scripts/run-command-authz-gate.sh          # deny-by-default NCMD authorization
scripts/run-ncmd-runtime-gate.sh           # Heimdall edge authz over a live broker (+ log-only rollout mode, T4/T5)
scripts/run-edge-resilience-gate.sh        # edge survives broker/OPC-UA loss, boots without a plant, announces its own death
scripts/run-write-exclusivity-gate.sh      # the edge presents an X.509 identity; a second client's write is refused by the server
scripts/run-command-identity-gate.sh       # a command carries a verified requester; the rule's principal is enforced
scripts/run-command-ledger-gate.sh         # commands leave a chained record: intent before the plant is touched, outcome after
scripts/run-command-method-gate.sh         # an approved two-signature command proposal reaches the plant through Heimdall's method path once, and only once
scripts/run-command-work-order-gate.sh     # a tool selects a joining process only for the unit it was ordered for, while that unit stands there
scripts/run-command-node-gate.sh           # Heimdall is its own Sparkplug edge node (the command edge) and leaves the data edge to Muninn
scripts/run-endpoint-binding-gate.sh       # a command link names the OPC UA server it may call; Heimdall calls no other, not even one its trust list accepts
scripts/run-activation-gate.sh             # T3 — four-eyes SoD, content seal, rollback, edge bind
scripts/run-lineage-gate.sh                # T4 — tamper-evident hash chain, edge fail-close
scripts/run-identity-gate.sh               # T5 — dual-signed activation, signed head, edge fail-close
scripts/run-activation-authz-gate.sh       # T6 — deny-by-default authZ, maker-checker, edge revocation
scripts/run-anchored-activation-gate.sh    # T7 — four-eyes head + external anchor, rollback/co-rollback caught
scripts/run-break-glass-gate.sh            # break-glass — four-eyes moved to mint time; marked, verifiable, edge still binds
scripts/run-key-rotation-gate.sh           # a signing key rotates without breaking history; an expiring certificate is announced
scripts/run-model-reconciliation-gate.sh   # the vendor's copy of a model against the governed one; divergence named per member
scripts/run-huginn-seam-gate.sh            # a write to governed equipment that is not the edge, found by running the real Huginn
scripts/test-huginn-seam-gate.sh           # the seam gate on its synthetic capture plus missing-input controls; exit 0 alone is never PASS
scripts/run-federation-gate.sh             # multi-site — enterprise template + cross-domain anchor + federated audit
scripts/run-yggdrasil-spine-gate.sh        # Mimir → Bifrost → Muninn northbound spine
scripts/run-yggdrasil-full-loop-gate.sh    # closed loop: observe → command → observe
```

## 모듈

```
core/      the governed model + evaluators — schema, spec/conformance, acl (+OPA-in-wasm),
           template, provenance, activation (T3/T4/T5 identity, T7 anchor), the command ledger,
           vendor reconciliation and the conduit projection. Pure logic, no broker.
gates/     the pre-deploy CLI over core (the `gates` jar).
heimdall/  the runtime edge — NCMD authorization + activation binding, fail-closed.
sim/       an embedded Eclipse Milo OPC-UA server the gates drive end-to-end.
```

### sim의 Line2

- `Line2/Station1`, `Line2/Station2`, `Line2/Station3`은 `StationType`이다: `Running` (Boolean), `UnitId` (String), `VisitId` (String), `VisitPresent` (Boolean).
- `Line2/Station1/Nutrunner1`과 `Line2/Station1/Nutrunner2`는 Station1 아래에 배치된 `ToolType`이다: `Torque` (Double), `Running`, `UnitId`, `VisitId`, `VisitPresent`.

sim은 `Line1/Mixer1`, `Line1/Mixer2`, `BodyShop/Weld1` 외에도 forseti의 시나리오 드라이버를 위해 `urn:bifrost:opcua:sim` 네임스페이스에서 문자열 식별자로 `Line2` 폴더를 제공한다. 22개 멤버는 클라이언트 기준 읽기 전용이며, 상태는 Good이고 초기값은 `false`, `""`, `0.0`이다. 각 멤버 `M`마다 거버넌스 쓰기 필터 바깥에 익명 쓰기가 가능한 제어 항목 `Sim/M.Value`(멤버의 DataType)와 `Sim/M.StatusCode`(UInt32)가 있다. 제어 항목을 읽으면 마지막으로 받아들인 설정값을 얻는다. 잘못된 DataType이나 null, 배열을 쓰면 `Bad_TypeMismatch`로 거부되며 아무것도 바뀌지 않는다.

멤버는 다음 스캔에서만 바뀐다. 스캔은 모든 제어 항목을 하나의 소스 타임스탬프가 붙은 단일 스냅샷으로 모든 멤버에 커밋하며, 타임스탬프는 스캔마다 엄격히 증가한다. 새로 쓰지 않은 설정은 유지되며, 스캔 전에 여러 번 쓰면 마지막 쓰기가 이긴다(last-write-wins). 하나의 Write 요청에 담긴 항목은 항상 같은 스캔에 반영되므로 드라이버는 요청 하나로 설비 스냅샷 하나를 기록한다. 스캔 주기는 `-Dbifrost.sim.scanMs=<ms>`(1..86400000, 기본값 1000)로 지정한다. 이 값은 Mixer1의 재스탬프(re-stamp) 주기도 함께 설정하며, 잘못된 값을 지정하면 sim은 시작할 때 메시지를 표시하고 멈춘다.

`-Dbifrost.sim.joiningResultMs=<ms>`(1..86400000)를 지정하면 체결기가 체결 한 건을 마칠 때마다 결과를 OPC UA 이벤트로 보낸다. 이 옵션을 주지 않으면 이벤트와 관련 형식 모두 생성하지 않는다. 체결기는 차량이 있는 상태에서 `Running`일 때 지정한 간격마다 체결을 한 건씩 끝낸다. 결과에는 최종 토크, 토크 상하한(10~45 N·m), 합격 여부, 차량(`UnitId`), 체결 위치(차량마다 `J1`부터 다시 센다), 그 순간 선택된 프로그램, 체결기 이름, 순번이 담긴다. 토크와 시각은 같은 스캔의 스냅샷 값이다. 이벤트는 `Server` 객체에서 구독하며, 이벤트 형식은 `JoiningSystemResultReadyEventType`의 하위 형식이다. 형식 이름과 필드, NodeId는 OPC 40450-1과 OPC 40001-101(1.01.0)을 따른다. 파형, 단계, 오류처럼 보내지 않는 구조는 이름만 둔 부분 구현이다.

`-Dbifrost.sim.weldRobots=<n>`(1~4)을 지정하면 용접 셀 `Body/WeldCell/Cell`과 로봇 `Body/WeldCell/Robot1..n`이 생기며, 지정하지 않으면 주소 공간은 그대로 유지된다. 셀과 로봇은 `Running`, `UnitId`, `VisitId`, `VisitPresent` 항목을 가지며 `Line2`와 같은 `Sim/` 제어 노드로 동작하고, 로봇마다 `SelectJoiningProcess` 메서드가 있다. `joiningResultMs`를 함께 지정하면 차체가 있는 상태에서 `Running`인 로봇이 간격마다 용접을 한 점씩 끝내고 결과를 보낸다. 결과에는 용접 전류(kA), 용접 시간(ms), 가압력(kN)과 각각의 상하한(프로그램 목표값의 ±10%)이 담기며, 이벤트 형식과 순번은 체결기와 함께 쓴다.

## 빌드 및 테스트

```bash
mvn install     # Java 17 · 1,501 tests (core 1053 · heimdall 209 · gates 162 · sim 77)
                # also writes target/bifrost-sbom.{json,xml} — one CycloneDX 1.6 SBOM
                # for the whole reactor (45 components, licences resolved)
```

## 솔직한 적용 범위와 한계

이 저장소는 시스템 아키텍처 레퍼런스 구현이며, 한계를 숨기지 않고 그대로 적었다. 아래 목록은 요약본이며, 각 항목을 해결해야 하는 조건까지 담은 상세본은 [docs/ENTERPRISE.md](docs/ENTERPRISE.md)에 있다.

- **인가는 역할/속성 기반이 아닌 주체(principal) 직접 부여 방식이다(T6).** 정책에 각 주체를 명시하며(기본 거부, maker-checker), RBAC 역할과 ABAC 속성은 향후 과제다. 정책 파일은 평문이다(부트스트랩과 변경 관리는 대역 외 처리, 정책 서명은 아직 미구현). authZ는 authN을 전제한다. 서명을 끄면 인가할 인증 주체가 없으므로 인가도 동작하지 않는다. 권한 회수는 바인딩 시점 기준(bind-fresh)으로 적용된다(실행 중인 엣지는 다음 기동 시 다시 확인한다).
- **앵커링의 강도는 앵커의 외부(off-box) 보호 수준을 넘지 못한다(T7).** 2인 서명(four-eyes) 헤드와 외부 증인(witness)이 롤백을 *드러나게* 하지만, `FileAnchorStore`는 로컬 생성물이어서 동반 롤백(co-rollback) 시 제자리에서 덮어쓸 수 있다. 단독 재앵커링은 막지만 동반 롤백은 막지 못한다. 실제 롤백 방지 효과는 증인이 장비 외부(off-box)에서 실제로 변조 방지(tamper-resistant)되어야 성립한다(보호된 git 원격 저장소 / 서명된 태그 / TPM 단조 카운터). `GitAnchorStore`는 그 확장 경계를 보여 주지만, 로컬에 커밋된 앵커 저장소는 여전히 같은 장비(on-box)에 남는다. git 앵커 디렉터리가 레지스트리 *안쪽*으로 해석되면 게이트와 Heimdall 모두 **강하게 경고(WARN)**한다. 같은 곳에 둔 증인은 감시 대상 트리와 함께 롤백되므로, 동반 롤백을 실제로 막으려면 `ANCHOR_DIR`을 별도의 외부 저장소로 지정해야 한다. 앵커링은 서명을 전제하므로(`ANCHORED` ⊃ `SIGNED`), 서명을 끄면 아무런 동작도 하지 않는다.
- **헤드 최신성(freshness)은 온라인 서명 서비스가 아니라 유지보수 주기를 따른다.** 망분리(air-gapped) 현장에서는 갱신할 때마다 두 사람이 직접 작업해야 하므로 기본 수명은 90일(`P90D`)이다. Bifrost는 시간 상태를 저장하지 않는다. 롤백 방지는 `AnchorStore` 증인과 대조하는 단조 증가 `headVersion` 검사에 의존하며, 같은 장비(on-box)에 둔 증인은 레지스트리를 복원할 때 함께 복원된다.
- **집행은 끌 수 있으며, 이는 지원하는 모드다.** `ENFORCEMENT_LOG_ONLY`(기본값 off)를 켜면 엣지는 모든 명령을 평가하되 하나도 거부하지 않는다. 원래 차단될 명령도 `[BRIDGE] LOG-ONLY would-deny`로 로그만 남기고 그대로 적용한다. 가동 중인 공장에 첫날부터 라인을 멈출 위험 없이 엣지를 도입할 수 있도록 마련한 모드다([docs/ADOPTION.md](docs/ADOPTION.md) 4단계). 켜진 상태와 꺼진 상태 모두 기동 시 `[BRIDGE] enforcement = …` 줄을 출력하므로 로그에서 현재 모드를 언제든 확인할 수 있다. 형식이 잘못된 페이로드 거부나 기동 시 원장 신뢰 검사는 무력화하지 **않는다**. 대조할 모델을 신뢰할 수 없는 브리지는 트래픽을 그대로 통과시키지 않고 기동에 실패한다. 이 모드로 남겨 둔 배포 환경은 아무것도 집행하지 않는다.
- **신뢰 앵커는 평문 레지스트리 파일이다**(`authorized-keys.jsonl`). 키 부트스트랩과 배포는 대역 외(out-of-band)로 처리한다(PKI/OIDC/CRL 없음). **키 교체(rotation) 기능은 있지만 폐기(revocation) 기능은 없으며, 둘은 혼동하기 쉽다.** `identity rotate-key`는 `notAfter`를 기록해 키를 사용 중단 처리하고 새 서명을 막는다. 반면 이미 서명한 항목은 일부러 계속 인증한다. 엔트리에 key id가 없고 타임스탬프도 자체 기입(self-asserted) 값이기 때문이다. "그 키를 교체했다"를 "그 키는 더 이상 피해를 줄 수 없다"로 받아들이면 오산이다. 과거 서명을 무효화하려면 OT 현장에 흔히 없는 시간 소스가 필요하다. 인증서 갱신도 마찬가지로 수동 자체 서명 방식이다. 후속 인증서의 지문(thumbprint)이 바뀌므로 엣지를 재기동하기 **전에** 대역 외로 서버에 전달해야 한다.
- **이 README 도입부의 주장**("거버넌스되고, fail-closed로 동작하며, 출처가 검증된 계약이 아니면 … 공장 현장이나 통합 네임스페이스에 도달하지 못한다")은 Heimdall(엣지)과 Muninn(피더)이 배포된 경로를 가리킨다. 기존 수집 도구를 런타임으로 그대로 쓰는 현장에서는 Heimdall도 Muninn도 경로에 들어가지 않는다. 그 현장에는 거버넌스 경로(설정 내보내기, 레지스트리 비교, 운영자용 읽기 전용 화면)만 있다. 그 설계는 [docs/ENTERPRISE.md §13](docs/ENTERPRISE.md#13-governed-model-vs-vendor-runtime)("채택 이후: 수집 도구에서 이루어진 변경")에 있으며, 구현이 아닌 설계 상태로 표시되어 있다. 이 경로에서는 Bifrost 측이 수집 도구에 절대 쓰지 않는다. 도구에서 발견된 write-back은 아직 Bifrost 안에서 받을 주체가 없는 선언된 쓰기 경로로 기록되므로, 가시화될 뿐 집행되지는 않는다. Heimdall을 거치지 않는 것은 Heimdall이 볼 수 없다.
- **벤더 모델 비교는 구현했지만 직접 수집(fetch)은 구현하지 않았다.** `gates model-reconcile`은 벤더에서 내보낸 모델을 거버넌스 정의와 비교해 멤버별 불일치를 명시한다. 포트에 **세분화 수준(granularity)**이 포함되어 있어 blob 단위 제품은 객체 단위 제품보다 약하게 기록한다. 하지만 실행 중인 Kepware, Ignition, ThingWorx에 직접 연결하는 기능은 없다. 내보내기 결과는 누군가 건네준 **파일** 형태로 전달된다. 또한 **생성 방향은 아예 없다**. 벤더 설정을 생성하거나 푸시하는 기능은 전혀 없다. 비교 결과에서 불일치가 나와도 두 사본이 *다르다*는 사실만 증명할 뿐, 어느 쪽이 옳은지는 증명하지 않는다.
- **Huginn 연동 경계는 산출물을 건네주는 방식이며, 인터페이스 불일치는 해소하지 않고 우회했다.** `gates conduit-project`는 거버넌스 대상 conduit을 Huginn이 읽는 `CommunicationPolicy`로 출력하고, `run-huginn-seam-gate.sh`는 실제 Huginn을 실행해 엣지가 아닌 주체가 거버넌스 대상 설비에 쓰기를 시도할 때 보고되는지 증명한다. **두 저장소 사이에 코드 의존성은 없으며**(경계를 넘는 것은 정책 파일 하나이고, 문서는 서로 링크하며 `run-huginn-seam-gate.sh`는 옆에 체크아웃한 Huginn을 실행한다), 두 도구가 공유하는 프로토콜도 없다. 여기에 세 가지 한계가 따른다. 설비-주소 바인딩은 **탐지가 아니라 선언 방식**이다. 생성물은 누가 쓸 수 있는지만 적고 누가 읽을 수 있는지는 적지 않은 **조각(fragment)**이므로, 단독으로 쓰면 정상 historian까지 전부 탐지(flag)한다. 마지막으로 **가시성은 집행이 아니다**. 우회 시도에 차단이 아니라 책임 주체만 붙을 뿐이다.
- **적합성(conformance) 송출 검사는 구조 + 범위 수준이다**: 적합성 검사는 구조와 허용 범위를 확인한다.
- **데모 규모** — 단일 브로커, 단일 엣지, 단일 인스턴스, localhost 환경이다. 시뮬레이터의 전달은 즉시 setpoint = PV로 반영된다(공정 물리 모델이 아닌 거버넌스 루프). **연합(federation) 게이트도 예외가 아니다. 두 "사이트"를 한 장비 위에 함께 띄운다.** 다중 사이트 운영이 아니라 다중 사이트 *토폴로지*를 증명한다.
- 일부는 AI의 도움을 받아 개발했으며, 모든 설계와 게이트 결과는 작성자가 실제로 구동한 서비스를 대상으로 검증했다.

## 오프라인 매핑 발행

`mapping` 게이트는 공개된 Tyr 와이어 스키마(1.0.0–2.34.0)의 동봉 사본을 기준으로 Tyr 매핑 제안을 독립 검증한다. Tyr 코드는 임포트하거나 호출하지 않는다. 근거 번들(evidence bundle)을 고정하고, 등록된 서로 다른 Ed25519 키의 2인 승인(four-eyes)을 요구하며, 불변 파일 릴리스를 원자 단위로(atomically) 발행한다. 런타임 활성화와 장비/SQL/쓰기 실행은 제외한다. 위 테스트 중 485개가 이 경로를 다룬다(core 479 · gates CLI 6, 2026-12-13 실측). [경계, 계약 버전 및 사용법](docs/MAPPING-PUBLICATION.md).

제안 버전 2.28.0과 2.29.0에는 매핑의 출처 해석(Mimir 해석 스냅샷과 Tyr 편집기 문서)을 담은 Tyr의 선택형 해석 근거 매니페스트가 실린다. 2.28.0은 Ignition 8.3.10 태그 엔드포인트 1개(Tyr P4-F D0 슬라이스)를, 2.29.0은 엔드포인트 1개의 stage C 후보(상태가 `candidate`인 Tyr 편집기 2.16.0 전환 계획) 1개를 허용한다. Bifrost는 Tyr나 Mimir와 코드를 공유하지 않고, 실린 스키마의 동봉 바이트 사본만 읽어 자체 코드로 순서대로 검사하며 첫 위반에서 즉시 거부한다. 먼저 기능과 무결성(버전, 핀, 실린 파일의 원시 SHA-256, 재계산 다이제스트, 문서 간 참조, 재계산 워크스페이스 SHA-256)을, 다음으로 지원 규칙(Bifrost가 직접 재계산한 엔드포인트 클로저, 가상 실행, 계획, 상태, 매핑과 스냅샷 엔드포인트 대응)을 확인하므로 해시를 모두 다시 계산해 바꿔 넣은 태그도 여전히 거부된다. 세부 규칙은 [docs/MAPPING-PUBLICATION.md](docs/MAPPING-PUBLICATION.md)에 있다.

## 라이선스

[Apache-2.0](LICENSE)
