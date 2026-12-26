# Архитектура мульти-операторного кластера

**Статус:** обязателен для любого изменения в bootstrap кластера, deploy, DKG или составе участников.
**Аудитория:** все, кто пишет или ревьюит код, пересекающий границы нод.
**Спутник:** `testnet-enclave-bump-procedure.{en,ru}.md` (конкретный operator runbook для testnet'а сегодня).

> **Исправление (2026-12-11) — governance и FROST.** Два утверждения прежних версий документа не совпадали с кодом. (1) Источник истины о составе — **не** on-chain SignerList: им является запечатанная эпоха signer-list в каждом энклаве, которая меняется только по дескриптору, подписанному governance-полномочием, и с согласием энклавов текущих участников; on-chain SignerList — её проекция. (2) FROST/DKG-доли **не участвуют** ни в кастоди, ни в governance; шаги DKG в §5–§9 описывают более ранний дизайн и для смены состава не нужны. §1, §3.3, §3.4 исправлены ниже; §13 описывает governance-полномочие (2 из 3 операторских ролей) так, как оно реализовано.

## 0. Зачем нужен этот документ

Эта система — perpetuals DEX, чья гарантия безопасности — "ни один оператор не может перевести средства пользователей в одиночку". Эта гарантия выживает только если кластер выполняет **те же кодовые пути** на testnet'е и mainnet'е. Двухрежимные codebase'ы (один путь для testnet'а, другой для production'а) утекают допущениями: testnet валидирует один набор поведений, аудит затем возражает на другой набор в production'е, мы переписываем, переписанное снова частично временное, и мы зацикливаемся. Каждая петля наблюдаема как комментарий "потом перепишем для production'а", флаг `--testnet-only`, SSH-цепочка которая оркестрирует код, который должен оркестрировать сам себя.

Этот документ фиксирует правила. Правила сформулированы как обязательства, а не пожелания.

**Обязательство.** Каждый subcommand и модуль, пересекающий границу ноды, проходит **single-mode check** перед мержем:

1. Работает ли он одинаково на testnet'е и mainnet'е?
2. Встраивает ли он какое-либо межоператорское допущение — SSH к VM peer'а, общая файловая система, центральный bastion — которое production не может выполнить?

Если ответ на (1) — нет, или на (2) — да, изменение не мержится. Переписываем.

**Operator workflow это НЕ system code.** Человек-оператор (или AI-ассистент действующий от его имени) может SSH'иться в свои собственные VM, запускать Ansible playbook'и, fan-out скрипты через parallel-ssh, водить deployment'ы с центрального bastion'а который он контролирует — это его sysadmin-тулинг. Ничего из этого не живёт в нашем репозитории. Когда этот документ говорит "система делает X", имеется в виду наш закоммиченный код делает X. Когда говорит "оператор делает X", имеется в виду что человек (возможно с AI-ассистентом) делает X используя свой персональный тулинг, вне нашего репо.

Критическое следствие: testnet сегодня, где один человек запускает три ноды и SSH'ится между ними свободно, не другой режим. Системный код, работающий на testnet'е — тот же код, что работает на mainnet'е. Единственная разница — топология операторов: один человек владеет тремя нодами (testnet) против трёх независимых людей, каждый владеющий одной нодой (mainnet).

## 1. Trust model

> **Operating mode caveat (2026-05-01).** Trust model ниже — это **aspirational target** который держится когда кластер запускается N независимыми human operator'ами с zero trust между ними. Сегодня проект в `product-sandbox-single-operator` mode (один физический оператор играет все N ролей); operator-vs-operator zero-trust property не может enforce'иться когда N=1 в человеческих terms. См. `docs/development-operating-model.md` §1.1 — что suspended в этом mode и как выглядит mainnet sync под ним. Этот документ остаётся authoritative architecture для `product-sandbox-multi-operator` и `production` modes.

Доверие, которое мы оказываем каждому компоненту:

| Компонент | Доверенный? | Что может | Что не может |
|---|---|---|---|
| Intel SGX enclave (после DCAP attestation'а) | Да | Хранить sealed state (эпоху signer-list, свой XRPL-ключ подписи, состояние клиентов); подписывать своими ключами; проверять governance-дескрипторы по полномочию, вшитому в его measurement (§13); выполнять AEAD над ECDH-derived ключами | Персистить что-либо переживающее MRENCLAVE bump; общаться без прохождения через host |
| Host OS на VM каждого оператора | Нет | Читать/писать любой файл вне enclave'а; манипулировать сетью; наблюдать тайминг enclave'а | Читать память enclave'а; подделать DCAP quote; произвести shares соответствующие другому MRENCLAVE |
| Оператор (человек, запускающий свою ноду) | Нет относительно других операторов | Управлять своей VM; наблюдать свою сеть; подменять или останавливать свой host бинарник | Получить доступ к VM другого оператора; подписать multisig транзакцию в одиночку (quorum 2-of-N для N≥3); произвести enclave-bound key material другого оператора |
| XRPL ledger | Да (в рамках Byzantine-resilience consensus'а) | Отражать SignerListSet, AccountSet, Payment транзакции; обеспечивать durable публичное хранилище для `AccountSet.Domain` operator entries | Быть односторонне переписанным любой стороной; разрешать operator-internal disputes |
| libp2p mesh между orchestrator'ами | Authenticated, не confidential | Нести gossipsub topic'и которые ноды публикуют и слушают; обеспечивать peer-discovery | Заменять end-to-end attested encryption (мы накладываем Path A v2 поверх для share transport'а) |

Cluster invariants, выпадающие из этого:

1. **Ни один оператор не может подписать withdrawal в одиночку.** XRPL multisig с quorum ≥ 2 предотвращает это; SignerList — on-chain authority и обновляется только quorum-met multisig'ом.
2. **FROST не участвует ни в кастоди, ни в governance.** XRPL-кастоди — кворум независимых ECDSA-ключей в SignerList (№1); governance — полномочие ролей (§13). FROST-группа, если она есть, — отдельный механизм пороговой подписи Шнорра для Bitcoin/Taproot-ветки: её групповой ключ не входит в XRPL SignerList, XRPL её подписи не проверяет, и ни один шаг смены состава или governance не зависит от DKG.
3. **Ни один оператор не может ротировать состав операторов.** Смене состава нужны (а) дескриптор именно этого перехода, подписанный не менее чем порогом различных governance-ролей (§13) и проверенный внутри каждого энклава по ключам ролей, вшитым в его measurement, и (б) согласие энклавов текущих участников, которые сцепляют переход со своей запечатанной эпохой signer-list. Эта запечатанная эпоха и есть источник истины о составе. On-chain SignerList — её проекция: итоговый SignerListSet мультиподписывается текущим кворумом и подтверждается обратно в энклавы.
4. **Ни один оператор не может в одиночку заблокировать прогресс.** N-1 из N операторов могут подписать и выполнить (если quorum достигнут).
5. **Production-mode недостижим без работающего enclave-software-upgrade mechanism сохраняющего real customer state.** Foundation invariant установленный 2026-05-02 после discovery что текущий Mode S sync rip-and-replace'ит sealed state. Построение DEX features поверх unfounded upgrade assumption запрещено. Текущие sandbox modes (§1.1, §1.2 of `docs/development-operating-model.md`) допускают state-loss потому что держат no real customer state; production-mode (§1.3) требует чтобы сначала приземлился cross-enclave Local Attestation migration mechanism (Path A). См. `feedback_upgrade_path_is_foundation.md` для правила и `feedback_tee_thesis_no_chain_state.md` — почему chain-checkpointing не альтернатива.
6. **Signing-policy check orchestrator-anchored — Pattern 318 deviation acknowledged.** Orchestrator-anchored signing-policy check (X-C1 hardening per audit Round 4-6) живёт в коде которое контролирует operator host и SGX не attestирует. Compensating control — loopback constraint в трёх слоях: enclave `bind_address` self-check (perp REQ-6 C3), orchestrator `ensure_loopback_url` на `local_signer.enclave_url` (perp REQ-6 C2), OS firewall ACLs (out-of-band, см. `feedback_firewall_topology_neutrality.md`). Любое будущее изменение делающее `/pool/sign` non-loopback ИЛИ любой новый signing path обходящий `validate_signing_policy` invalidate'ит эту equivalence и требует свежий policy-anchor analysis (Pattern 318 deviation per audit playbook). Structurally-correct enclave-anchored alternative (`ecall_check_pending_signing`) отслеживается как RESP-5 §C5 follow-up, запланирован post-mainnet-thaw.
7. **Production-mode недостижим без reproducible MRENCLAVE produced независимо ≥N operators.** Foundation invariant установленный 2026-05-03 (peer of #5). Если только один оператор может произвести given MRENCLAVE, multi-operator trust model вырождается в "trust one operator's build environment" — supply-chain compromise того одного host'а равен compromise всей группы. Build не требует SGX hardware; prerequisite — committed reproducible Dockerfile (`EthSignerEnclave/Dockerfile.azure`) с pinned toolchain versions, GHA build-gate который publishes MRENCLAVE per commit, и N-of-M cross-check procedure где ≥N независимых operators rebuild и publish bit-identical MRENCLAVE values которые потом registered на on-chain MRENCLAVE allowlist (per REQ-7). Текущие sandbox modes (§1.1, §1.2 of `docs/development-operating-model.md`) допускают single-operator builds потому что не держат real customer state; production-mode (§1.3) gated на этом rule И на #5. См. `docs/build-requirements.{en,ru}.md` для layered Build / Sign / Run policy и `feedback_reproducible_build_foundation.md` для правила.

## 2. Operator scope

Каждый оператор владеет:

- Своим железом: типично одна SGX-capable VM (Azure DCsv3 в текущем testnet'е). Контролирует её OS, сетевую конфигурацию, root access, физический-или-виртуальный decommissioning.
- Своими enclave-internal ключами (FROST share, ECDH identity). Существуют только внутри его enclave'а; даже сам оператор не может их прочесть.
- Своими бэкапами: enclave sealing означает что бэкапы вне enclave'а бесполезны против MRENCLAVE bump. "Бэкап" оператора фундаментально социальный (заново войти в кластер после fresh enclave'а).
- Своим XRPL operator account'ом. Его master key сгенерирован его enclave'ом на первом запуске, остаётся внутри enclave'а, подписывает multisig участия.

Ни один оператор не имеет:

- Доступа — SSH, файлового, сетевого, никакого — к VM другого оператора.
- Копии FROST share другого оператора. По конструкции DKG и инвариантам Path A v2 transport'а только держатель-enclave когда-либо видит свой собственный share.
- Authority менять SignerList, escrow account state, или cluster membership без quorum-met multisig'а.
- Возможности знать, честен ли host другого оператора, malicious или offline, кроме как через наблюдаемое on-chain или libp2p поведение.

Кластер — emergent property из N независимых операторов, которые согласовали (off-chain) tag релиза софта, развернули его независимо, зарегистрировали свой публичный материал on-chain, и достигли quorum'а на полученном SignerList'е.

## 3. Cross-node coordination — что использует система

Три канала, в порядке приоритета:

### 3.1 libp2p mesh + gossipsub

Orchestrator daemon на каждой ноде поддерживает libp2p mesh (порт 4001 в текущей testnet топологии). Authenticated peer соединения через libp2p noise protocol. Gossipsub topic'и несут cluster-internal сообщения.

Topic'и в использовании:

| Topic | Направление | Payload | Существует |
|---|---|---|---|
| `perp-dex/path-a/peer-quote` | каждая нода периодически публикует | DCAP quote bound to (shard, group_id, ECDH pubkey) | да |
| `perp-dex/path-a/share-v2` | sender → recipient (filtered) | AEAD-wrapped FROST или DKG share envelope | да |
| `perp-dex/cluster/dkg-step` | leader → all | DKG ceremony coordination signal (round-1-go, round-2-go, finalize) | новый (Phase 2.1c-replacement) |

libp2p — единственный канал cross-node coordination для live cluster operation. Всё что должно происходить между нодами во время DKG, share rotation, или membership change идёт через него. В production code нет пути "out-of-band SSH из coordinator'а".

### 3.2 DCAP cross-attestation (Path A v2)

Операторы не доверяют host'ам друг друга, но доверяют enclave'ам друг друга при условии что DCAP их аттестует. Path A v2 protocol (`docs/path_a_ecdh_over_dcap.md` в enclave-репо) даёт каждому enclave'у verified peer ECDH identity, заполняет per-peer attestation cache (5-минутный TTL), и предоставляет AEAD primitive используемый share transport'ом. Path A v2 — субстрат под libp2p share-v2 topic'ом — libp2p доставляет envelope, Path A v2 делает безопасной саму доставку.

### 3.3 On-chain XRPL state

XRPL ledger — durable, публичная, tamper-evident память кластера. Используем для трёх вещей:

| Что живёт on-chain | Поле | Обновляется |
|---|---|---|
| Cluster membership (проекция) | `SignerList` на escrow account'е | SignerListSet, мультиподписанный текущим кворумом, после того как governance-дескриптор (§13) и согласия энклавов запечатали новую эпоху |
| ECDH pubkey каждого оператора | `AccountSet.Domain` на собственном XRPL account'е каждого оператора | Каждый оператор независимо |
| Cluster operations (withdrawals и т.д.) | Payment / Escrow транзакции на escrow account'е | 2-of-N multisig подписанный orchestrator'ами |

`Domain` — поле 256 байт на каждом XRPL account'е. Используем его для публикации ECDH identity public key каждого оператора. Формат структурированный: `xperp-ecdh-v1:<33-byte hex>`. Discovery для любой ноды: query `AccountObjects` escrow account'а → получить SignerList → для каждого entry query `AccountInfo` → распарсить `Domain` → извлечь ECDH pubkey. Никакого отдельного registry, никакой off-chain coordination для pubkey discovery.

### 3.4 Out-of-band — только governance

Некоторые решения inherently социальные: кто в initial set операторов, когда bump'ить MRENCLAVE для security release, как реагировать на инцидент. Они происходят на любом канале, который выберет группа операторов (Discord, mailing list, отдельный governance contract). Этот документ не специфицирует off-chain канал, потому что system code никогда не читает с него. Система читает из off-chain governance **governance-дескрипторы, подписанные governance-ролями** (§13) — смены состава, изменения allowlist MRENCLAVE, UNL-политику, genesis лога — и operator roster. Энклавы проверяют дескрипторы; on-chain транзакции вроде `SignerListSet` следуют из них.

## 4. Различие operator workflow vs system code

System code в этом репозитории отвечает за всё, что происходит между нодами во время cluster operation. Это исчерпывающе покрыто §3 выше: libp2p, Path A v2, on-chain.

Operator workflow — что делает человек (или его ассистент) для оперирования его ноды:

- SSH в собственную VM
- Запуск `systemctl` для управления сервисами
- Использование Ansible / parallel-ssh / one-off bash скрипта для fan-out той же node-local команды на несколько собственных VM (актуально на testnet'е где один человек владеет всеми тремя)
- Прохождение sequence-of-steps процедуры через чтение runbook'а и выполнение каждого шага по очереди

Operator workflow — его собственный, ему его и проектировать и поддерживать. System code не предполагает существование какого-либо конкретного workflow тулинга. Когда этот документ ссылается на operator activity (например, "оператор разворачивает свою ноду"), он описывает runbook step который оператор выполняет используя свой собственный тулинг, не Rust subcommand который мы поставляем.

Single-mode check из §0 предотвращает протекание: Rust subcommand требующий `ssh user@another-operator's-host` для функционирования — это system code встраивающий cross-operator workflow assumption. Это fail'ит check.

## 5. Cluster lifecycle

Шесть событий в жизни кластера. Каждое описано конкретно в §6–§9.

| Событие | Частота | Drivers |
|---|---|---|
| **Genesis** | Один раз | Все N founding операторов независимо + designated founder для trusted-dealer escrow setup'а |
| **Steady state** | Непрерывно | Orchestrator daemon на каждой ноде работает; libp2p mesh persist'ит; on-chain operations выполняются на multisig'е |
| **MRENCLAVE bump** | Per security release (редко) | Каждый оператор независимо; coordinated start signal off-chain; новый DKG следует |
| **Operator addition** | Редко (governance) | Existing quorum + новый оператор; SignerListSet добавляет члена; новый DKG |
| **Operator removal** | Редко (governance / emergency) | Existing quorum (excluding removed); SignerListSet удаляет члена; новый DKG |
| **Disaster recovery** | Per-incident | Affected оператор + remaining quorum; сводится к membership change + новый DKG |

Все пять событий после genesis механически одинаковы: governance-дескриптор (§13) разрешает изменение, энклавы участников дают согласие и запечатывают новую эпоху, текущий кворум мультиподписывает итоговый SignerListSet. (В ранних версиях было «затем бежит новый DKG»; кастоди и governance он не нужен.) Genesis особенный только потому что нет текущего quorum'а для подписи.

## 6. Bootstrap protocol — genesis

N founding операторов off-chain согласовали tag релиза софта. Согласовали XRPL operator address'а друг друга. Согласовали quorum (типично 2-of-3 или 3-of-5). Согласовали кто играет роль founder'а для trusted-dealer escrow setup'а.

### 6.1 Каждый оператор независимо разворачивает свою ноду

Каждый оператор, на своей собственной VM, выполняет:

1. `git checkout <release-tag>` обоих репозиториев.
2. `docker build --no-cache -f Dockerfile.azure ...` для enclave образа. Верифицирует что полученный SHA256 `enclave.signed.so` и MRENCLAVE совпадают с опубликованными в release tag'е (см. §7.1).
3. `cargo build --release` для orchestrator binary.
4. Кладёт артефакты в их canonical paths на VM (`/home/<user>/perp/`).
5. Конфигурирует startup аргументы orchestrator'а: enclave URL (только loopback), libp2p listen address, libp2p peer addresses (другие N-1 публичные адреса операторов, согласованные off-chain), database URL, без escrow address пока.
6. Стартует enclave service. Запускает single `node-bootstrap` команду на этой VM (см. §10) для генерации XRPL keypair оператора внутри enclave'а; enclave seal'ит private key и эмитит публичный xrpl_address + compressed_pubkey.

После этого шага каждый оператор обладает (локально) свежесгенерированным `node-<i>.json` содержащим его xrpl_address, compressed_pubkey, и authentication session_key.

### 6.2 Каждый оператор публикует свой ECDH pubkey on-chain

Каждый оператор query'ит свой enclave для его ECDH identity public key (`/v1/pool/ecdh/pubkey`) и сабмитит `AccountSet` транзакцию на свой XRPL operator account, выставляя `Domain` в structured hex value: `xperp-ecdh-v1:<33-byte ECDH pubkey hex>`. Сабмит со своей собственной машины через XRPL JSON-RPC; SSH не задействован.

После этого все N operator account'ов публично несут свой ECDH pubkey. Любая сторона (включая peer'ов, observer'ов, аудиторов) может это запросить standard XRPL `AccountInfo` request'ом.

### 6.3 Off-chain согласование initial SignerList'а

Операторы обмениваются своими `node-<i>.json` файлами через off-chain канал (Discord, email). Каждый верифицирует что content совпадает с тем что он сам сабмитил. Финальная согласованная SignerList composition — set из N xrpl_address'ов с quorum'ом K.

Это единственный шаг, который НЕ enforce'ится system code'ом. Это governance. Система наблюдает результирующий on-chain SignerListSet и доверяет только ему.

### 6.4 Founder запускает trusted-dealer escrow setup

Designated founder запускает `escrow-init` (см. §10) с любой машины с internet access'ом. Этот subcommand:

1. Генерирует свежий secp256k1 XRPL wallet (escrow account).
2. Faucet-funds его (testnet) или founder funds его из своих собственных XRP holdings (mainnet — точный механизм governance, здесь не специфицирован).
3. Сабмитит `SignerListSet` с N согласованными operator address'ами и quorum'ом K.
4. Сабмитит `AccountSet asfDisableMaster`. С этого момента у founder'а нет особой authority над escrow.
5. Пишет seed в canonical path (`~/.secrets/perp-dex-xrpl/escrow-<env>.json`, mode 0600).
6. Печатает escrow address.

Seed file output шага 5 уникален для этой команды — он документирует что founder когда-то им владел, но post-disable у seed'а нет операционной мощи. Храним для proof of provenance и forensics.

После этого шага escrow address публичный, SignerList on-chain, master отключён.

### 6.5 Операторы публикуют escrow address своим orchestrator'ам

Каждый оператор обновляет startup configuration своего orchestrator'а чтобы включить escrow address (значение броадкаст'ится операторам founder'ом; верифицируемо on-chain любым). Они рестартуют свой orchestrator. Orchestrator теперь boots, присоединяется к libp2p mesh'у, наблюдает on-chain SignerList, и начинает discovering peer ECDH pubkeys через `AccountInfo` queries против SignerList members.

### 6.6 libp2p mesh формируется

Каждый orchestrator dial'ит другие N-1 known peer addresses. Gossipsub mesh формируется автоматически. Никаких manual bootstrap шагов. Existing topic'и subscribed.

### 6.7 Cross-node DCAP attestation rounds

Existing periodic peer-quote announcer (одна задача на FROST group, на orchestrator, период 240s) публикует DCAP quotes bound to `(shard_id, group_id, ECDH_pubkey)`. На genesis нет FROST `group_id` пока, поэтому announcer использует bootstrap sentinel `group_id = 32 нулевых байта`. Другие orchestrator'ы получают announcement, вызывают `verify-peer-quote` против своего локального enclave'а для заполнения `peer_attest_cache` для sentinel'а.

В пределах ~10 минут после того как все операторы online, attestation cache каждого enclave'а заполнен для каждого peer ECDH pubkey'я под sentinel'ом.

### 6.8 DKG ceremony через libp2p

Согласованный ceremony leader (per off-chain agreement, часто `pid=0`) инициирует DKG публикуя на новом `perp-dex/cluster/dkg-step` topic'е: typed message stream покрывающий round-1-start, round-1.5-export, round-2-import-status, finalize. Каждый orchestrator обрабатывает каждый шаг локально (вызывая `/pool/dkg/round1-generate`, `/pool/dkg/round1-export-share-v2` и т.д. enclave'а на своём собственном loopback enclave'е) и публикует step-completion ack'и на том же topic'е. Round-1.5 envelopes публикуются на existing `perp-dex/path-a/share-v2` topic'е с discriminant'ом обозначающим DKG-bootstrap context.

Когда все N orchestrator'ов acknowledge finalize и leader cross-проверил их `group_pubkey` outputs (broadcast'нутые через topic), leader публикует final-ack message содержащий canonical group_pubkey. Каждый orchestrator записывает его локально и обновляет свою `frost_group_id` configuration.

Полная ceremony завершается в том же time bound'е что и testnet manual procedure (~35 секунд wall-clock для N=3) но без вовлечения operator SSH.

### 6.9 Steady state

Orchestrator'ы работают с:
- libp2p mesh stable
- `frost_group_id` известен и сконфигурирован
- Periodic peer-quote announcer работает с реальным `frost_group_id`
- `frost_group` инициализирован в каждом enclave'е; может подписывать

Кластер теперь готов для withdrawals (multisig submitted через XRPL `submit_multisigned`), order processing, deposit detection и т.д.

## 7. MRENCLAVE bump (coordinated upgrade)

### 7.1 Reproducible build — фундамент

Каждый release несёт Git tag. Release process производит deterministic MRENCLAVE который любой оператор может воспроизвести запуская:

```
git checkout <tag>
docker build --no-cache -f Dockerfile.azure -t perp-dex:<tag> .
docker run --rm perp-dex:<tag> sha256sum /build/out/enclave.signed.so
docker run --rm perp-dex:<tag> sgx_sign dump -enclave /build/out/enclave.signed.so -out /tmp/sigstruct -dumpfile /tmp/sigstruct.txt
# Прочитать MRENCLAVE field из /tmp/sigstruct.txt
```

Release tag включает expected MRENCLAVE в его release notes / signed announcement'е. Оператор чей local build производит другой MRENCLAVE имеет non-reproducible build — он расследует и фиксит до deploy.

Reproducible build — что делает "мы все запускаем тот же MRENCLAVE" верифицируемым без того чтобы кто-то из нас доверял другим. Каждый оператор независимо подтверждает.

### 7.2 Каждый оператор независимо разворачивает

Каждый оператор, на своей собственной VM:

1. Верифицирует что его built MRENCLAVE совпадает с published MRENCLAVE release tag'а.
2. Запускает `node-deploy` (см. §10) локально на своей VM. Этот subcommand останавливает локальные сервисы, swap'ит binaries с backup'ом, рестартует enclave only.

Sealed state на каждом enclave'е не переживает MRENCLAVE bump. `frost_group` data каждого оператора утрачена после swap'а (сохранена только как forensic backup directory). Это by design: enclave не имеет понятия decryption keys для старых shares peer enclave'а.

### 7.3 Coordinated rollout

Bump координирован через off-chain governance: операторы согласуют deploy window. Каждый оператор разворачивается в пределах этого window. libp2p mesh детектирует "N orchestrator'ов online с новым MRENCLAVE" через periodic peer-quote announcer (peer-quote messages теперь аттестуют новый MRENCLAVE).

### 7.4 Свежий DKG следует

Как только N операторов online с новым MRENCLAVE и их attestation caches заполнены для sentinel `group_id`, кластер запускает свежий DKG через §6.8 выше. Новый `group_pubkey`. Старый escrow остаётся on-chain — тот же address, тот же SignerList — просто новая FROST group под ним. Existing SignerList escrow'а не затронут (XRPL multisig использует per-operator XRPL keys, которые были сгенерированы в §6.1 и seal'ятся через MRENCLAVE bumps только если оператор выбрал их сохранить; в текущем testnet'е нет, поэтому отдельный operator-rekey бежит вместе; в mainnet'е операторы могут выбрать иначе, но это per-operator решение).

## 8. Membership changes

### 8.1 Добавить оператора

Off-chain, existing операторы согласуют добавить оператора M+1. Новый оператор независимо билдит и разворачивается (§6.1). Публикует свой ECDH pubkey on-chain (§6.2). Existing операторы верифицируют что новый MRENCLAVE совпадает (§7.1). Один existing оператор draft'ит `SignerListSet` с N+1 signers и распространяет для подписи; existing-quorum multisig подписывает и сабмитит.

После того как SignerListSet приземлился, кластер наблюдает новый membership. Свежий DKG следует (§6.8) через N+1 операторов с новым threshold'ом (типично `ceil((N+1)*2/3)` или per governance).

### 8.1a Узел входит в набор, формирования которого не видел (governance-билет входа)

Узел без набора подписантов (новый участник или участник, восстанавливающийся после потери данных) получает текущий набор от пиров. На эпохе 1 (генезис) достаточно дескриптора основателей. На любой более поздней эпохе его энклейв запечатывает набор только под подписями k governance-ролей над **билетом входа**: дескриптор эпохи набора плюс собственный подписывающий аккаунт узла плюс одноразовый nonce, выданный его энклейвом для этого входа. Билет называет один вход одного узла, поэтому старые настоящие подписи набора повторно подать ему нельзя. Узел запускается с `--join-admin-listen <socket>`. Дальше:

1. На присоединяющемся узле: `perp-dex-orchestrator join-ticket-pending --admin <socket> > ticket.json`. Команда печатает запрос, записанный его join brain: escrow, эпоху, prev_epoch_hash, op, member, набор и кворум, присоединяющийся узел, nonce и digest.
2. Каждая подписывающая роль: `scripts/gov-roles.sh sign-join-ticket --role-dir <каталог роли> --sig-dir ./jsigs --request ticket.json`. Команда показывает все подписываемые поля до подписи. Затем `scripts/gov-roles.sh combine --sig-dir ./jsigs`.
3. На присоединяющемся узле: `perp-dex-orchestrator join-ticket-supply --admin <socket> --authority-epoch E --join-nonce N --descriptor-sigs <descriptor_sigs_hex>`. Join brain делает импорт при следующей доставке.

Рестарт энклейва присоединяющегося узла забывает nonce. Тогда join brain записывает новый запрос, и для него нужен новый билет.

### 8.2 Удалить оператора

Та же форма. Existing-quorum (excluding removed оператора) draft'ит и подписывает SignerListSet с N-1 signers. Приземляется on-chain. Свежий DKG через N-1 операторов.

### 8.3 Почему это тот же primitive что MRENCLAVE bump с code perspective

Оба события заканчиваются: "effective membership кластера изменился; требуется свежий DKG". System code имеет один DKG ceremony driver (§6.8). Он бежит после любого membership-affecting события. Нет special-case "мы были 3, теперь 4" пути.

## 9. Disaster recovery

Три сценария, все сводящиеся к membership change.

### 9.1 Оператор X теряет свой share (host crash, MRENCLAVE bump и т.д.)

Если только X затронут и N-1 операторов всё ещё держат valid shares: кластер всё ещё может подписывать на quorum'е K (предполагая K ≤ N-1). Чтобы X re-join'нулся, запустить §8.1 — обращаться с X как с новым добавлением (с новой ECDH identity post-fresh-enclave). Эквивалентно свежий DKG с тем же membership set, просто X стартует с нуля.

Если несколько операторов затронуты и мы падаем ниже quorum'а: on-chain escrow несигнируем. Кластер должен ребилдиться с genesis (§6) с тем же escrow account address — операторы сабмитят новый SignerListSet через... они не могут, потому что не могут достичь quorum'а. Этот случай — continuing on-chain backstop founder'а: master key escrow'а был отключён в §6.4, поэтому founder не может помочь. Recovery — XRPL-level operation которая out of scope здесь; consult XRPL recovery mechanisms (none unilateral). Этот сценарий — почему кластер ДОЛЖЕН поддерживать как минимум quorum live операторов в любой момент.

### 9.2 Ключ оператора X скомпрометирован (host malicious, у атакующего enclave X'а)

Existing операторы детектируют compromise через on-chain misbehavior или off-chain signal. Они запускают §8.2: удалить X через SignerListSet подписанный N-1 honest операторами (предполагая N-1 ≥ K). Свежий DKG с N-1.

Если quorum не может быть достигнут без X (K = N), кластер в риске и должен оперировать осторожно пока membership не вырастет (§8.1) или X не recover'ится (§9.1).

### 9.3 Оператор X offline indefinitely

Неотличимо от §9.2 с perspective кластера. Та же recovery procedure: запустить §8.2 для удаления X. Если оператор возвращается позже, обращаться как с новым добавлением (§8.1).

## 10. Subcommand model

Система exposes четыре класса subcommand'ов. Каждый committed subcommand укладывается в один класс.

### 10.1 Node-local — бежит на одной ноде

Node-local subcommand affects только ноду на которой бежит. Может читать локальный enclave (loopback HTTPS), писать локальную файловую систему, query'ить XRPL JSON-RPC (read-only или signing с keys этой ноды). НЕ принимает node addresses или SSH targets как input.

Примеры:
- `operator-setup` (existing, переименуется в `node-bootstrap`): сгенерировать operator keypair этой ноды в локальном enclave'е; эмитировать `node-<i>.json`.
- `node-config-apply` (новый): query on-chain SignerList; для каждого члена query их `Domain`; собрать локальный `signers_config.json` с `local_signer` выставленным в entry этой ноды; рестартануть локальный orchestrator service.
- `node-deploy` (новый): swap локальные binaries, управлять локальными systemd сервисами. Заменяет SSH-driven `cluster-deploy`.

### 10.2 XRPL-only — бежит откуда угодно с интернетом

XRPL-only subcommand не общается с никаким enclave'ом. Использует XRPL JSON-RPC для query state или submit транзакций.

Примеры:
- `escrow-init` (новый): faucet-fund escrow, submit SignerListSet, submit AccountSet asfDisableMaster, write seed file. Заменяет `setup_testnet_escrow.py`.
- `domain-set` (новый, sub-step `node-bootstrap`): submit AccountSet на operator account'е этой ноды с `Domain = xperp-ecdh-v1:<hex>`. Опционально включён в `node-bootstrap`.

### 10.3 Cluster-coordinated — бежит на одной ноде, drives через libp2p

Cluster-coordinated subcommand бежит на одной ноде и drives cluster-wide operation через gossipsub. НЕ использует SSH. Другие ноды участвуют благодаря тому что их orchestrator daemon слушает relevant gossipsub topic.

Примеры:
- `dkg-coordinate` (новый): на одной ноде (leader), публикует `perp-dex/cluster/dkg-step` сообщения; followers отвечают вызовом локальных enclave endpoints; leader ждёт finalize-ack'и; эмитит group_pubkey по успеху. Заменяет SSH-driven `dkg-bootstrap`.

### 10.4 Чего НЕ существует

Нет subcommand'а который принимает список "remote nodes" и SSH'ится в них. Нет "fan-out" режима. Нет testnet-only пути. Операторы желающие запустить node-local subcommand на нескольких своих собственных VM делают это своим собственным sysadmin тулингом вне этого репозитория.

## 11. Текущий код mapped to model

### 11.1 Production-grade primitives

Эти существуют и корректны под multi-operator моделью:

- `xrpl-perp-dex-enclave`: ECDH identity, DCAP cross-attestation, Path A v2 share transport, DKG v2 wire format, FROST signing primitives.
- `orchestrator/src/p2p.rs`: libp2p mesh + gossipsub topic'и для `peer-quote` и `share-v2`.
- `orchestrator/src/path_a_redkg.rs`: existing share-export driver (для share rotation, не bootstrap DKG). Loopback admin route. Соблюдает no-cross-operator-SSH правило.
- `orchestrator/src/withdrawal.rs`: multisig withdrawal flow через XRPL `submit_multisigned`. Enclave каждого оператора подписывает своим собственным ключом; aggregation on-chain.
- `orchestrator/src/cli_tools.rs::operator_setup`: node-local. Генерирует keypair оператора через локальный enclave, эмитит `node-<i>.json`. Будет promoted до `node-bootstrap` и расширен чтобы также публиковать `Domain`.

### 11.2 Уволенный SSH-driven debt

Следующие SSH-driven модули существовали в течение Phase 2.1c transition'а. Они нарушали multi-operator модель (каждый встраивал cross-operator SSH допущение которое production не может выполнить). Они уволены.

- ~~`orchestrator/src/dkg_bootstrap.rs`~~ (commits `5fe5aa1`+`78710a9` + retired в 2.1c-F): SSH-driven DKG ceremony. Заменён на `dkg-coordinate` (cluster-coordinated, libp2p-driven).
- ~~`orchestrator/src/cluster_deploy.rs`~~ (commit `fefd3c9` + retired в 2.1c-F): SSH-driven multi-node binary swap + service lifecycle. Заменён на `node-deploy` (node-local). Coordinated MRENCLAVE bumps — governance, не одна команда.

### 11.3 Replacement plan — выполнен

| Phase | Subcommand | Класс | Заменяет | Status |
|---|---|---|---|---|
| 2.1c-A | `node-bootstrap` | node-local | `operator-setup` (rename + extend with Domain publish) | ✅ landed `b068ecb`+`cc4e25f`+`e95ebcc` |
| 2.1c-B | `escrow-init` | XRPL-only | `setup_testnet_escrow.py` | ✅ landed `d64ce67`+`dc2bcd0` |
| 2.1c-C | `node-config-apply` | node-local | новый | ✅ landed `0e41678` |
| 2.1c-D | `dkg-coordinate` | cluster-coordinated (libp2p) | `dkg-bootstrap` (SSH) | ✅ live-validated `dc54fa4`+`2f4385b` |
| 2.1c-E | `node-deploy` | node-local | `cluster-deploy` (SSH) | ✅ live-validated `9130033`+`2f4385b` |
| 2.1c-F | retire `dkg_bootstrap.rs` + `cluster_deploy.rs` | (delete) | (retiring debt) | ✅ landed `396eace` |

Phase 2.1c полностью выполнен и live-validated. Репозиторий больше не содержит SSH-driven cross-operator кодовых путей.

### 11.4 Phase 2.2 — governance (membership change)

§8 add/remove-operator раскладывается на уже отгруженные примитивы плюс один новый wedge: governance multisig через `SignerListSet`. Phase 2.2 добавляет его без ослабления X-C1 invariants которые существующий signing relay уже enforces.

| Phase | Surface | Класс | Status |
|---|---|---|---|
| 2.2-A | `validate_signing_policy` per-`TransactionType` dispatcher + `validate_signerlist_set_specific` (14 constraint'ов, 28 unit-тестов) | (в `p2p.rs`) | ✅ landed `fce46ff` |
| 2.2-B | wire-level integration tests против in-process axum mock enclave'а (4 `#[tokio::test]`) | (в `p2p.rs`) | ✅ landed `f7a707f` |
| 2.2-C | `signerlist_update.rs` admin route (`POST /admin/signerlist-update`) + `--signerlist-admin-listen` CLI flag (18 unit-тестов) | cluster-coordinated | ✅ landed `0b1dae5`; маршрут удалён 2026-12-06 (его заменил β-поток: запечатать эпоху → спроецировать → подтвердить) |
| 2.2-D | live testnet rotation 2-of-3 ↔ 3-of-3, on-chain подтверждение | (live-only) | ✅ validated 2026-04-29 |

Relay теперь принимает два `TransactionType`'а — `Payment` (сохранён verbatim, audit-approved) и `SignerListSet`. У каждого tx type свой dedicated validator со своим constraint set'ом; универсальная X-C1 hardening (replay guard, peer allowlist, per-peer rate limit, source-account binding, multisig marker, signer-identity binding) живёт в dispatcher'е и применяется к каждому allowed type'у. Equal-weight (`SignerWeight=1`) и SignerQuorum∈[2, N] enforced pre-sign — quorum-math footgun'ы недостижимы.

Полный §8 add/remove-operator flow теперь code-complete: `node-bootstrap` (новый оператор) → `signerlist-update --add r…` (existing-quorum multisig через relay) → on-chain SignerListSet → `node-config-apply` (каждый оператор re-discovers roster) → `dkg-coordinate` (свежий group_pubkey под новым membership). Никакого SSH; никакой ручной XRPL-cli ceremony; никакого per-environment branching'а.

## 12. Глоссарий

| Термин | Определение |
|---|---|
| Operator | Сторона, запускающая одну ноду в кластере. Владеет своей VM, своим enclave'ом, своим XRPL operator account'ом. Может быть человеком или организацией. |
| Node | VM одного оператора, запускающая enclave + orchestrator. |
| Enclave | Intel SGX TEE запускающий наш `enclave.signed.so` со специфичным MRENCLAVE. Sealed state bound to MRENCLAVE. |
| MRENCLAVE | SHA256-based identity конкретного enclave binary. Тот же source + тот же toolchain производит тот же MRENCLAVE (reproducible build). |
| Founder | Сторона выполняющая trusted-dealer escrow setup на genesis. После AccountSet asfDisableMaster у founder'а нет on-going authority. |
| Quorum | Required-weight threshold on-chain SignerList'а для multisig'а. K-of-N, с K ≥ 2 в любой реалистичной конфигурации. |
| FROST group | Set операторов участвовавших в одной DKG ceremony. Каждый участник держит sealed share; вместе они могут произвести одну BIP340-style подпись. |
| Path A v2 | ECDH-over-DCAP протокол для cross-machine share transport'а. Wraps shares в AES-128-GCM keyed на enclave-pair ECDH после того как обе стороны DCAP-аттестировали друг друга. |
| ECDH identity | Per-enclave secp256k1 keypair используемый только для Path A transport'а. Отличный от FROST signing keys. Public key публикуется on-chain через `AccountSet.Domain`. |

## 13. Governance-полномочие: операторские роли и люди

### 13.1 Что подписывает полномочие

Одно полномочие подписывает каждое governance-решение, которое читает система:

| Решение | Подписываемый объект | Кто проверяет |
|---|---|---|
| Смена состава (add / remove / set, и стартовый состав) | дайджест membership-дескриптора (raw ed25519) | энклав каждого участника — при согласии и при founding |
| Allowlist MRENCLAVE (добавить / убрать доверенный measurement) | дайджест allowlist-дескриптора | каждый энклав, держащий allowlist (в том числе через реплицируемый лог) |
| UNL-политика собственной цепочки ноды (доля SPV-кворума, якорь свежести) | дайджест дескриптора UNL-политики (`PERP_UNL_POLICY_GOV_DESCRIPTOR_v1`, `sign-unl-policy-descriptor`) | энклав этой ноды (`/admin/unl-policy`) |
| Параметры доверия UNL реплицируемого лога (запись лога UNL_POLICY, меняющая долю SPV-кворума) | дайджест дескриптора UNL-политики лога (`PERP_UNL_LOG_POLICY_GOV_DESCRIPTOR_v1`, `sign-log-unl-policy-descriptor`) | энклав каждого участника при применении записи; перепривязка только якоря подписи владельца не несёт |
| Genesis реплицируемого лога | дайджест genesis-дескриптора лога | энклав каждого участника |
| Operator roster (кто какую admin-операцию может вызывать) | файл roster, SSHSIG в namespace `perp-roster` | каждый orchestrator (`operator_roster::load_baked`) |

Каждый дескриптор связывает свои точные поля; дескрипторы allowlist, обоих видов UNL-политики и genesis лога связывают ещё и управляющий MRENCLAVE и дайджест эпохи signer-list, поэтому подпись действительна только в одном поколении энклава.

### 13.2 Роли, а не люди

Полномочие — это набор **governance-ролей**. Роль — один ed25519-ключ в собственной директории у того, кто его держит. Энклав и orchestrator видят только **ключи** ролей; кто их держит, они не знают и проверить не могут.

- Дизайн — **2 из 3 ролей**: решению нужны подписи не менее чем двух различных ключей ролей.
- Роли — не люди. Сегодня один человек держит все три директории ролей и подписывает три раза, по разу на роль — так отрабатывается поток 2 из 3. Позже один человек может держать две роли, а другой — третью. Код нигде не предполагает «один человек — одна роль» и не предполагает, что существуют три человека.
- Порог защищает от потери или компрометации **одного ключа роли**. Держит ли один человек два ключа ролей — организационное решение, программа этого не видит.

### 13.3 Правило

Объект должны подписать не менее `threshold` **различных** ключей ролей:

- подпись одной и той же роли, данная дважды, считается один раз;
- подпись ключом, который не является ролью, не считается (энклав её игнорирует; инструменты оператора и загрузчик roster отвергают весь bundle);
- подпись над другим дескриптором не считается;
- размер bundle ограничен (не более 16 подписей); лишние подписи игнорируются и не считаются;
- порог обязан быть строгим большинством ролей (`2k > n`); таблица, нарушающая это, не компилируется ни в одном из репозиториев.

Bundle дескриптора — конкатенация 64-байтных подписей, по одной на роль. Файл подписи roster (`<roster>.sig`) — конкатенация SSHSIG, по одной на роль.

### 13.4 Где живёт полномочие

Ключи ролей и порог **вшиты в measurement энклава** (`EthSignerEnclave/Enclave/gov_authority_baked.h`) и продублированы в orchestrator (`orchestrator/src/gov_authority.rs`). Это закоммиченный исходный код: каждый оператор, пересобравший тег, получает тот же MRENCLAVE и может прочитать, каким ключам он доверяет. Хост не может их изменить или понизить порог.

Поэтому смена ключей ролей — это смена measurement: один PR меняет оба файла (`scripts/gov-roles.sh bake-snippet` печатает обе таблицы), а новый measurement выкатывается через Path-A bump. Запись allowlist для нового measurement подписывается полномочием **работающего** measurement; с момента bump действует полномочие нового.

Текущее содержимое в исходниках: три роли, порог 2. Роль 1 — существующий governance-ключ; ключи ролей 2 и 3 созданы 2026-12-22 их держателями, каждый на своей машине. Измерение доверяет этой авторизации только начиная с Path-A-обновления, которое его выкатывает; измерения, собранные раньше, доверяют одной роли 1 с порогом 1. Тестнет-кластер работает на измерении 2-из-3 с Path-A-обновления 2026-12-23. Тест оркестратора `baked_authority_equals_the_enclave_bake_input` требует совпадения обеих таблиц (`docs/vectors/enclave-gov-authority-baked.h` — дословная копия файла анклава).

### 13.5 Практический поток

`scripts/gov-roles.sh` (запускается на машине подписанта, никогда не на ноде):

```sh
# один раз, держателем ключей: три директории ролей, ключи 0600, печатаются только публичные ключи
scripts/gov-roles.sh init                       # ~/.secrets/perp-dex-xrpl/gov-role-{1,2,3}/
scripts/gov-roles.sh bake-snippet --threshold 2 \
  --role-dir ~/.secrets/perp-dex-xrpl/gov-role-1 \
  --role-dir ~/.secrets/perp-dex-xrpl/gov-role-2 \
  --role-dir ~/.secrets/perp-dex-xrpl/gov-role-3

# дескриптор: запуск по разу на роль (один человек или разные), затем combine
for r in 1 2; do
  scripts/gov-roles.sh sign --role-dir ~/.secrets/perp-dex-xrpl/gov-role-$r --sig-dir ./sigs -- \
    sign-mrenclave-govern-descriptor --op add --mrenclave … --escrow … --proposed-epoch … \
    --prev-allowlist-hash … --governing-mrenclave … --membership-epoch-digest …
done
scripts/gov-roles.sh combine --sig-dir ./sigs   # печатает descriptor_sigs_hex

# смена параметров доверия UNL реплицируемого лога (на admin-листенере лога у лидера):
#   POST /v1/admin/log/unl-dials/build {pinned_ledger_seq, quorum_num, quorum_den}
#     -> escrow, proposed_epoch, prev_hash, governing_mrenclave, membership_epoch_digest, descriptor_digest
for r in 1 2; do
  scripts/gov-roles.sh sign --role-dir ~/.secrets/perp-dex-xrpl/gov-role-$r --sig-dir ./sigs-dials -- \
    sign-log-unl-policy-descriptor --escrow … --proposed-epoch … --prev-hash … \
    --pinned-ledger-seq … --quorum-num … --quorum-den … \
    --governing-mrenclave … --membership-epoch-digest …
done
scripts/gov-roles.sh combine --sig-dir ./sigs-dials -- --expect-digest <descriptor_digest>
#   POST /v1/admin/log/unl-dials/propose {proposed_epoch, prev_hash, pinned_ledger_seq, quorum_num,
#     quorum_den, descriptor_sigs_hex}   (отказ, если различных ролей с проверенной подписью меньше порога)

# roster: по одной SSHSIG на роль, затем один bundle-файл рядом с roster
scripts/gov-roles.sh sign-roster --role-dir ~/.secrets/perp-dex-xrpl/gov-role-1 --roster cluster_roster.v4.toml
scripts/gov-roles.sh sign-roster --role-dir ~/.secrets/perp-dex-xrpl/gov-role-3 --roster cluster_roster.v4.toml
scripts/gov-roles.sh combine-roster --roster cluster_roster.v4.toml   # пишет cluster_roster.v4.toml.sig
```

`sign-log-unl-policy-descriptor` подписывает собственный домен реплицируемого лога; подпись `sign-unl-policy-descriptor` (собственная цепочка ноды) лог отвергает, и наоборот. Якорь должен попасть не дальше 256 леджеров ниже леджера, который доказывает запись: подписывайте со свежим валидированным леджером и сразу отправляйте propose; лидер выбрасывает удерживаемый шаг, чей якорь отстал, и роли подписывают заново.

Каждый `sign` отказывает ключу, который не является ролью целевого measurement. `combine` отказывает, если хоть одна подпись не проверяется, сделана не ролью, сделана над другим дескриптором, или различных ролей меньше порога. Директорию роли можно перенести на другую машину другому человеку; больше ничего не меняется.

### 13.6 Работа под полномочием 2-из-3

Каждое governance-решение, которое проверяет работающее измерение, требует подписей минимум двух ролей над точным дескриптором. Три следствия для операторов:

- **Перед подключением узла.** Подключение проверяется по текущей эпохе списка подписантов: дескриптор этой эпохи (та же операция, эпоха, предыдущий дайджест и хеш набора, которыми она была основана) должен нести подписи минимум двух ролей. Если эпоха была подписана при старом измерении с одной ролью, держатели ролей заново подписывают этот дескриптор до подключения; иначе подключение отклоняется.
- **Подписание без участия человека.** Любая автоматизация, подписывающая по расписанию (например, переподписание якоря свежести), должна выдавать пакет минимум из двух подписей ролей. Задание с одной ролью анклав отклоняет; оно остаётся выключенным, пока не подписывает достаточным числом ролей.
- **Доказательства при обновлении.** Во время Path-A-обновления сохраняйте на каждом узле список файлов нового каталога accounts до первого запуска нового измерения. Его первое сохранение заменяет импортированные старые имена файлов своими слотами, поэтому число файлов после запуска отличается; ранний список позволяет назвать каждый изменившийся файл.

