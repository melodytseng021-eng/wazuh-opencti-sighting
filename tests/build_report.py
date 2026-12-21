import json
import platform
from pathlib import Path

def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))

summary = load("docs/evidence/summary.json")
results = load("docs/evidence/test-results.json")
personal = load("docs/evidence/personal/test-results.json")
ps = load("docs/evidence/personal/summary.json")

name = input("請輸入姓名或課堂代號：").strip()
judgement = "兩筆案例的來源 IP 相同，唯一改變的測試條件是事件時間。第一筆在情資有效期間內，因此判定命中；第二筆發生於情資到期後，因此判定排除。"

b = summary["baseline"]
i = summary["improved"]

rows = "\n".join(
    f"| {r['event_id']} | {r['expected']} | {r['baseline']} | {r['improved']} | {'PASS' if r['passed'] else 'FAIL'} |"
    for r in results
)

personal_rows = "\n".join(
    f"| {r['event_id']} | {r['timestamp']} | {r['source_ip']} | {r['baseline']} | {r['improved']} |"
    for r in personal
)

report = f"""# Wazuh 與 OpenCTI 威脅情資比對及 Sighting 技術測試報告

- 作者：{name}
- 日期：2026-12-21
- 版本：1.0
- 選題：第 5 題

## 1. 研究問題與目的

本研究探討如何結合 Wazuh 告警與威脅情資，
透過來源 IP 及情資有效期限比對降低誤報。

研究假設為加入有效期限檢查後，
可排除過期或尚未生效的指標。

正常使用者輸入錯誤密碼、授權測試或共用 IP
也可能產生類似告警，因此命中不代表攻擊成功。

## 2. 情資來源

- [MITRE ATT&CK T1110.001](https://attack.mitre.org/techniques/T1110/001/)，版本 1.7。
- [OASIS STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/cs02/stix-v2.1-cs02.pdf)，2021-01-25。
- [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737)，2010 年 1 月。

本實驗使用 203.0.113.10 作為合成指標，
並非真實惡意 IP。有效期間為 2026-12-01 00:00 UTC
至 2026-12-11 00:00 UTC，不包含到期時間。

## 3. 系統環境與設計

- 環境：Ubuntu / WSL
- Python：{platform.python_version()}
- Git：2.53.0
- 告警來源：模擬 SRV01 的 Wazuh 格式合成資料
- 情資格式：STIX 2.1

資料流：

    Wazuh 告警 + STIX 情資
             |
       解析 IP 與時間
             |
       有效期限檢查
             |
       分類並產生 Sighting

原始方法只比對 IP，改良方法同時檢查 IP、事件時間、
主機欄位與情資有效期限，並將時間統一轉換為 UTC。

本次為離線測試，未驗證 Wazuh 與 OpenCTI 的即時串接。

## 4. 技術測試

執行指令：

    python3 src/analyze.py

| 案例 ID | 預期結果 | 原始方法 | 改良方法 | 驗證 |
|---|---|---|---|---|
{rows}

### 量化比較

| 指標 | 原始方法 | 改良方法 |
|---|---:|---:|
| 測試數 | {b['total']} | {i['total']} |
| 正確分類數 | {b['correct']} | {i['correct']} |
| 正確分類率 | {b['correct']/b['total']:.0%} | {i['correct']/i['total']:.0%} |
| 誤報數 | {b['false_positives']} | {i['false_positives']} |
| 漏報數 | {b['missed_matches']} | {i['missed_matches']} |
| 資料不足卻判定命中 | {b['unsupported_matches']} | {i['unsupported_matches']} |

本次共產生 {summary['sighting_count']} 筆 Sighting。

## 5. 個人對照測試

執行者：{name}

固定來源 IP、主機及規則等欄位，
僅改變事件時間。事件 ID 用來區分兩個案例。

| 案例 | 時間 | IP | 原始方法 | 改良方法 |
|---|---|---|---|---|
{personal_rows}

預期第一筆為 MATCH，第二筆為 EXCLUDE。

判斷說明（AI 協助整理）：{judgement}

本人核對：

- 主機：SRV01
- 規則 ID：5710
- 來源 IP：203.0.113.10
- 事件 ID：PERSONAL-001、PERSONAL-002

執行指令：

    python3 src/analyze.py --alerts data/personal_alerts.jsonl --expected data/personal_expected.json --output-dir docs/evidence/personal

個人測試產生 {ps['sighting_count']} 筆 Sighting。

證據：

- [個人測試輸入](../data/personal_alerts.jsonl)
- [個人預期結果](../data/personal_expected.json)
- [個人測試結果](evidence/personal/test-results.json)
- [原始欄位核對](evidence/personal/verification.txt)
- [個人操作截圖](evidence/personal/personal-verification.png)

## 6. 事件分析與處置

### Observed

- CASE-001、CASE-007 命中有效情資。
- CASE-002、CASE-006、CASE-008 不在有效期間。
- CASE-004 缺少 IP，CASE-005 缺少時間。
- Sighting 可以回查原始事件 ID。

### Inferred

加入有效期限檢查有助於降低誤報。
有效命中的告警值得優先追查，但不代表入侵成功。

### Unknown

真實登入結果、來源 IP 的操作者、完整主機活動及
情資可信度仍需要進一步確認。

### 處置與複測

1. 分析人員優先核對有效情資命中的告警。
2. 依 UTC 時間查看相關登入失敗與成功紀錄。
3. 系統管理員確認帳號操作及授權測試。
4. 情資分析人員確認指標有效性並補查缺少的欄位。
5. 更新資料後重新執行程式並比較結果。

## 7. 實驗限制

本研究使用合成資料與單一 IPv4 指標。
未測試真實告警的即時收集、完整 STIX 語法及 OpenCTI 匯入。
各測試案例獨立，並非真實攻擊事件的時間軸。
測試正確率不能直接代表真實環境的偵測效能。

## 8. AI 使用說明

使用 ChatGPT 協助研究設計、程式撰寫、測試案例規劃及報告整理。
本人執行程式、設定個人測試條件，
並負責核對證據、操作截圖及最終判斷。

## 9. 證據索引

- [分析程式](../src/analyze.py)
- [情資資料](../data/indicators.json)
- [Wazuh 告警](../data/wazuh_alerts.jsonl)
- [預期結果](../data/expected_results.json)
- [測試輸出](evidence/main-run.txt)
- [測試結果](evidence/test-results.json)
- [統計結果](evidence/summary.json)
- [Sighting 紀錄](evidence/sightings.json)

## 10. 結論

本次測試顯示，結合 IP 比對及有效期限檢查，
可改善合成告警的分類結果並建立可回查的觀測紀錄。
未來可使用實際 Wazuh 告警及 OpenCTI 情資進一步驗證。
"""

Path("docs/technical-test-report.md").write_text(
    report, encoding="utf-8"
)

print("Technical test report created successfully.")
