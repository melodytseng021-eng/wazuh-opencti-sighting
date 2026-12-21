# Wazuh-OpenCTI Sighting Analysis

## 專案介紹

本專案透過 Python 分析 Wazuh 格式的 SRV01 合成告警，
並比對 STIX 2.1 威脅情資指標及有效期限。

主要目的為降低單純 IP 比對造成的誤報，
並產生可回查原始事件的 Sighting 觀測紀錄。

## 執行環境

- Ubuntu / WSL
- Python 3.14.7（實際測試版本）
- Git 2.53.0
- 使用 Python 標準函式庫，無須安裝額外套件

## 重新執行測試

請在專案根目錄執行：

    python3 src/analyze.py

重新執行個人對照測試：

    python3 src/analyze.py --alerts data/personal_alerts.jsonl --expected data/personal_expected.json --output-dir docs/evidence/personal

## 測試成果

| 評估指標 | 原始方法 | 改良方法 |
|---|---:|---:|
| 測試案例 | 8 | 8 |
| 正確分類數 | 4 | 8 |
| 正確分類率 | 50% | 100% |
| 誤報數 | 3 | 0 |
| 漏報數 | 0 | 0 |
| 資料不足卻判定命中 | 1 | 0 |

本次共產生 2 筆有效 Sighting 紀錄。

## 專案資料

- src/：威脅情資比對程式
- data/：合成告警、情資及預期測試結果
- tests/：個人測試與報告產生工具
- docs/：技術測試報告
- docs/evidence/：測試輸出及操作截圖

## 報告與測試證據

- [技術測試報告](docs/technical-test-report.md)
- [測試結果](docs/evidence/test-results.json)
- [統計結果](docs/evidence/summary.json)
- [Sighting 紀錄](docs/evidence/sightings.json)
- [個人對照測試](docs/evidence/personal/test-results.json)

## 實驗限制

本專案使用合成資料進行離線測試，未進行 Wazuh 與 OpenCTI
的即時串接。產出的 Sighting 為簡化的可回查觀測紀錄，
未驗證直接匯入 OpenCTI 的相容性。

測試成果僅代表本次合成資料的分類表現，
不能直接視為真實環境的偵測準確率。
