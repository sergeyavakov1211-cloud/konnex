# Konnex HAR Farmer

GUI-приложение для автоматизации квестов Konnex testnet и синхронизации поинтов на [hub.konnex.world](https://hub.konnex.world/points). **Все URL, заголовки и тела запросов берутся из ваших HAR-файлов** — без «выдуманных» эндпоинтов.

## Требования

- Python 3.10+
- Windows / Linux / macOS с GUI (tkinter)

## Установка

```bash
cd d:\Konnex
py -3 -m pip install -r requirements.txt
```

## Как снять HAR и загрузить в программу

1. Откройте **Chrome / YaBrowser / Edge** → `F12` → вкладка **Network**.
2. Включите **Preserve log**, отключите кэш (Disable cache).
3. Пройдите сценарий **полностью вручную** (кошельки SubWallet + EVM):
   - [Faucet](https://subnets.testnet.konnex.world/faucet) — получение tKNX
   - [Quest](https://subnets.testnet.konnex.world/quest) — verify wallet, faucet, drone, buy alpha
   - [Hub Points](https://hub.konnex.world/points) — подключение EVM-кошелька
4. ПКМ по списку запросов → **Save all as HAR with content** (или Export HAR).
5. Сохраните отдельные файлы (как у вас):
   - `subnets.testnet.konnex.worldfaucet.har`
   - `subnets.testnet.konnex.quest.har`
   - `hub.konnex.worldconnectethwallets.har`
   - `x.comconnect.har` — кнопка **Connect X** на Hub (OAuth → X)
   - `hub.konnex.worldclaim_and_arcclaim.har` — **Follow Arc** + **Follow X** + клейм на Hub
   - `discord invite_claim.har` — **Join Arc Discord** (`discord.gg/sATZE99u68`)
   - `tg_invite_claim.har` — **Join Telegram** (`t.me/konnex_news`)
6. Запустите программу → вкладка **HAR Analyzer** → **Загрузить HAR файл(ы)** → выберите все `.har`.

После парсинга в логе появятся строки вида:

```text
[✓] quest_faucet: POST https://testnet-rpc2.konnex.world:30443/api/v1/quest/faucet
[✓] hub_auth_callback: POST https://hub.konnex.world/api/auth/callback/credentials
```

Если чего-то нет — допишите HAR, пройдя недостающий шаг в браузере.

## Запуск

```bash
py -3 main.py
```

При первом запуске без HAR откроется предложение загрузить файлы.

## Аккаунты

Вкладка **Аккаунты** → **Добавить**:

| Поле | Описание |
|------|----------|
| EVM address | Адрес для Hub (0x…) |
| EVM private key | Для подписи сообщений Konnex / SIWE |
| Substrate seed | Mnemonic SubWallet (для on-chain remark и Buy Alpha) |
| Proxy | `http://login:pass@ip:port` |

**CSV импорт** — колонки: `evm_address`, `evm_private_key`, `substrate_seed`, `proxy`

## Фарминг

1. Загрузите HAR.
2. Добавьте аккаунты с ключами и прокси.
3. Вкладка **Запуск фарминга** → выберите аккаунты → **Старт**.

Порядок шагов (из ваших HAR):

1. `POST /api/v1/quest/snag/verify-wallet` — подпись EVM  
2. `POST /api/v1/quest/faucet` — квестовый faucet  
3. Substrate `System.remark` — `konnex-job:v1:{netuid}:{task_hash}` (drone)  
4. `POST /api/v1/quest/drone/request` + опрос статуса  
5. Stake extrinsic + `POST /api/v1/quest/alpha-bought`  
6. Hub: CSRF → SIWE → `POST /api/auth/callback/credentials`
7. **Connect X** (опционально): `GET /api/twitter/auth` → OAuth X → `snag-render.com/api/twitter/auth/callback` — нужен `auth_token` в `twitter.txt`
8. **Follow X** (после Connect X `completed`): подписка на `@TheARCTERMINAL` и `@konnex_world` через X API → `POST /api/loyalty/rules/.../complete` (из HAR `claim_and_arcclaim`)

Быстрый клейм, если X уже привязан вручную на Hub:

```bash
py -3 main.py --hub-follow-x --no-discord
```

Бот проверяет привязку через `/api/users` (`userMetadata.twitterUser`), не только статус квеста Connect X.
9. Баланс: `GET /api/loyalty/accounts`

**Еженедельные 500 поинтов** на Hub — правило `Testnet Onchain Onboarding (Weekly)` (`external_rule`, interval `weekly`). Начисление идёт через Snag после выполнения testnet-квестов; отдельного `claim-weekly` в ваших HAR нет.

## Прокси 1:1 + антикластер

- Таблица `proxies` в SQLite: **один прокси = максимум один аккаунт** (`accounts.proxy_id UNIQUE`).
- У каждой пары свой **TLS fingerprint** (`curl_cffi` `impersonate`: chrome124, safari17_0, edge101…).
- Свои **User-Agent**, `sec-ch-ua`, `Accept-Language` — согласованы с impersonate (меньше кластеризации).
- Каждый воркер создаёт **новую изолированную сессию** — cookies не шарятся между аккаунтами.
- **429 / 403** → ротация fingerprint, сохранение в БД.
- Вкладка **Прокси**: импорт списка → **Связать 1:1 автоматически** → **Проверить все**.
- Фарм **не стартует**, если у выбранного аккаунта нет привязанного прокси.

CSV: колонки `evm_address`, `evm_private_key`, `substrate_seed`, `proxy` — прокси сразу привязывается 1:1.

## Импорт из `data/*.txt`

Положите файлы в папку `data/` (или выберите папку в GUI):

| Файл | Содержимое |
|------|------------|
| `wallets_eth.txt` | EVM private key (`0x…`) или `address:private_key` |
| `wallets_polkadot.txt` | Substrate mnemonic (12/24 слова) |
| `proxies.txt` | `user:pass@ip:port` (по одному на строку) |
| `twitter.txt` | **auth_token** или `auth_token:ct0` (для Connect X и Follow X на Hub) |
| `discord.txt` | Discord user token (`xxx.xxx.xxx`) или `email:pass:token` |
| `2captcha.txt` | API key [2captcha.com](https://2captcha.com/) для hCaptcha при join Discord (опционально) |

**Строка N** во всех файлах = **один аккаунт** + **один прокси** (1:1).

**Discord:** `discord.txt` + `--import-data` → Connect Hub (OAuth). **Join** в `nucleuscodes` и `konnex` (нужен `2captcha.txt`) — по умолчанию включён (`KONNEX_DISCORD_JOIN=1`). Отключить join: `--no-discord-join`. Без Discord: `--no-discord`.

`twitter.txt` и `discord.txt` опциональны — если файла нет, поле будет пустым.

GUI: **Аккаунты** → **Импорт data/*.txt**

```python
from db import Database
db = Database()
report = db.import_from_data_files()  # d:\Konnex\data\
print(report.summary())
```

## Структура проекта

| Файл | Назначение |
|------|------------|
| `main.py` | Точка входа |
| `gui.py` | Tkinter GUI (без CLI) |
| `parser.py` | `KonnexHARParser` |
| `worker.py` | `KonnexWorker` + HTTP/retries |
| `wallets.py` | EVM + Substrate подписи |
| `db.py` | SQLite (`konnex.db`) |

## Безопасность

- Сид-фразы и приватные ключи хранятся **локально** в `konnex.db`.
- Не коммитьте БД и HAR в публичные репозитории.

## Извлечённые из ваших HAR константы

- API: `https://testnet-rpc2.konnex.world:30443`
- Substrate WS: `wss://testnet-rpc1.konnex.world:39944/`
- Hub: `websiteId=7857ae2c-2ebf-4871-a775-349bcdc416ce`, `organizationId=dbe51e03-92cc-4a5a-8d57-61c10753246b`
- Weekly rule id: `f297bee2-ba12-4aec-9206-ef18c0c939aa` (500 KP)

## Ограничения

- On-chain шаги (drone remark, buy alpha) требуют **рабочий Substrate RPC** и баланс tKNX.
- `task_description_hash` для drone подставляется из HAR (`sample_task_description_hash`); при смене параметров квеста перезапишите HAR.
- Buy Alpha использует best-effort `SubtensorModule.add_stake`; при ошибке обновите HAR после успешной ручной покупки.
