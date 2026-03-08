import os
import time
import requests
import pandas as pd
import matplotlib.pyplot as plt
import json
from datetime import datetime

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
VULNERS_API_KEY = os.getenv("VULNERS_API_KEY", "")

SURICATA_LOG_FILE = "suricata_logs.csv"

TEST_IPS = [
    "8.8.8.8",
    "1.1.1.1",
    "185.220.101.1",
]

MAX_RETRIES = 3
RETRY_DELAY = 2


def request_with_retry(method, url, **kwargs):
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            response = requests.request(method, url, timeout=10, **kwargs)
            if response.status_code >= 500:
                raise requests.exceptions.HTTPError(f"Server error: {response.status_code}")
            return response
        except (requests.exceptions.RequestException, requests.exceptions.HTTPError) as e:
            print(f"Ошибка запроса ({method} {url}), попытка {attempt}/{MAX_RETRIES}: {e}")
            if attempt == MAX_RETRIES:
                return None
            time.sleep(RETRY_DELAY)


def check_ip_virustotal(ip_address):
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}

    response = request_with_retry("GET", url, headers=headers)
    if response is None:
        return None

    if response.status_code == 200:
        data = response.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {
            "ip": ip_address,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
        }
    else:
        print(f"Ошибка при проверке {ip_address}: {response.status_code}")
        return None


def search_vulnerabilities_vulners(query="Apache", max_results=10):
    url = "https://vulners.com/api/v3/search/lucene/"
    headers = {
        "X-Api-Key": VULNERS_API_KEY,
        "Content-Type": "application/json",
    }
    payload = {
        "query": f"{query} AND type:cve",
        "skip": 0,
        "size": max_results,
        "fields": ["id", "title", "description", "cvss", "published"],
    }

    response = request_with_retry("POST", url, headers=headers, json=payload)
    if response is None:
        return []

    if response.status_code == 200:
        data = response.json()
        vulnerabilities = []
        for item in data.get("data", {}).get("search", []):
            vuln = {
                "cve_id": item.get("_source", {}).get("id", "N/A"),
                "title": item.get("_source", {}).get("title", "N/A"),
                "cvss_score": item.get("_source", {}).get("cvss", {}).get("score", 0),
                "published": item.get("_source", {}).get("published", "N/A"),
            }
            vulnerabilities.append(vuln)
        return vulnerabilities
    else:
        print(f"Ошибка Vulners API: {response.status_code}")
        return []


def load_suricata_logs():
    try:
        df = pd.read_csv(SURICATA_LOG_FILE)
        print(f"Загружено логов Suricata: {len(df)}")
        return df
    except FileNotFoundError:
        print("Файл логов Suricata не найден, создаю тестовый DataFrame...")
        data = {
            "timestamp": [
                "2026-03-08T10:00:00",
                "2026-03-08T10:01:00",
                "2026-03-08T10:02:00",
                "2026-03-08T10:03:00",
            ],
            "src_ip": [
                "185.220.101.1",
                "185.220.101.1",
                "8.8.8.8",
                "10.0.0.5",
            ],
            "dest_ip": [
                "1.1.1.1",
                "8.8.8.8",
                "1.1.1.1",
                "8.8.8.8",
            ],
            "event_type": [
                "dns",
                "dns",
                "http",
                "dns",
            ],
        }
        df = pd.DataFrame(data)
        df.to_csv(SURICATA_LOG_FILE, index=False)
        print(f"Тестовый файл {SURICATA_LOG_FILE} создан.")
        return df


def analyze_ip_threats(ip_results_df):
    threats = []

    if ip_results_df.empty:
        return threats

    suspicious_mask = (ip_results_df["malicious"] > 0) | (ip_results_df["suspicious"] > 0)
    suspicious_ips = ip_results_df[suspicious_mask]

    for _, row in suspicious_ips.iterrows():
        severity = "HIGH" if row["malicious"] > 5 else "MEDIUM"
        threat = {
            "type": "Подозрительный IP",
            "target": row["ip"],
            "severity": severity,
            "details": f"Malicious: {row['malicious']}, Suspicious: {row['suspicious']}",
        }
        threats.append(threat)

        print(f" УГРОЗА ОБНАРУЖЕНА: IP {row['ip']}")
        print(f" Уровень: {severity}")
        print(f" Детали: Malicious={row['malicious']}, Suspicious={row['suspicious']}")
        print(f" Имитация блокировки IP {row['ip']}")
        print()

    return threats


def analyze_vulnerabilities(vuln_df):
    threats = []

    if vuln_df.empty:
        return threats

    high_mask = vuln_df["cvss_score"] >= 7.0
    high_vulns = vuln_df[high_mask]

    for _, row in high_vulns.iterrows():
        severity = "CRITICAL" if row["cvss_score"] >= 9.0 else "HIGH"
        threat = {
            "type": "Критическая уязвимость",
            "target": row["cve_id"],
            "severity": severity,
            "details": f"CVSS: {row['cvss_score']}, {row['title']}",
        }
        threats.append(threat)

        print(f"‼ КРИТИЧЕСКАЯ УЯЗВИМОСТЬ: {row['cve_id']}")
        print(f" CVSS Score: {row['cvss_score']}")
        print(f" Описание: {row['title']}")
        print(" ✅ Отправка уведомления администратору (имитация)")
        print()

    return threats


def analyze_suricata_logs(logs_df):
    threats = []

    if logs_df.empty:
        return threats

    dns_logs = logs_df[logs_df["event_type"] == "dns"]
    stats = dns_logs.groupby("src_ip").size().reset_index(name="dns_count")
    suspicious_src = stats[stats["dns_count"] > 2]

    for _, row in suspicious_src.iterrows():
        threat = {
            "type": "Подозрительный трафик",
            "target": row["src_ip"],
            "severity": "MEDIUM",
            "details": f"Частые DNS-запросы: {row['dns_count']} событий",
        }
        threats.append(threat)

        print(f"⚠ Подозрительный трафик от IP {row['src_ip']}")
        print(f" Количество DNS-событий: {row['dns_count']}")
        print(" Имитация уведомления в систему мониторинга")
        print()

    return threats


def generate_report(ip_threats, vuln_threats, suricata_threats,
                    ip_results_df, vuln_df, logs_df):
    report = {
        "timestamp": datetime.now().isoformat(),
        "summary": {
            "total_threats": len(ip_threats) + len(vuln_threats) + len(suricata_threats),
            "ip_threats": len(ip_threats),
            "vulnerability_threats": len(vuln_threats),
            "suricata_threats": len(suricata_threats),
        },
        "threats": ip_threats + vuln_threats + suricata_threats,
        "ip_analysis": ip_results_df.to_dict(orient="records"),
        "vulnerabilities": vuln_df.to_dict(orient="records"),
        "suricata_logs": logs_df.to_dict(orient="records"),
    }

    with open("threat_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=4)

    ip_results_df.to_csv("ip_analysis.csv", index=False)
    vuln_df.to_csv("vulnerabilities.csv", index=False)
    logs_df.to_csv("suricata_logs_processed.csv", index=False)

    print(" Отчёты сохранены: threat_report.json, ip_analysis.csv, vulnerabilities.csv, suricata_logs_processed.csv")
    return report


def create_visualization(vuln_df):
    if vuln_df.empty:
        print("Нет данных для визуализации")
        return

    bins = [0, 3.9, 6.9, 8.9, 10]
    labels = ["Low (0-3.9)", "Medium (4-6.9)", "High (7-8.9)", "Critical (9-10)"]

    vuln_df["cvss_range"] = pd.cut(vuln_df["cvss_score"], bins=bins, labels=labels)
    cvss_counts = vuln_df["cvss_range"].value_counts().reindex(labels, fill_value=0)

    plt.figure(figsize=(10, 6))
    colors = ["green", "yellow", "orange", "red"]
    plt.bar(cvss_counts.index, cvss_counts.values, color=colors)
    plt.xlabel("Уровень CVSS", fontsize=12)
    plt.ylabel("Количество уязвимостей", fontsize=12)
    plt.title("Распределение уязвимостей по уровню CVSS", fontsize=14, fontweight="bold")
    plt.xticks(rotation=15)
    plt.tight_layout()
    plt.savefig("vulnerability_analysis.png", dpi=300)
    print(" График сохранён в vulnerability_analysis.png")
    plt.close()


def main():
    print("=" * 60)
    print("АВТОМАТИЗИРОВАННЫЙ МОНИТОРИНГ И РЕАГИРОВАНИЕ НА УГРОЗЫ")
    print("=" * 60)
    print()

    print(" Этап 1: Сбор данных из источников...")
    print()

    print(" Проверка IP-адресов через VirusTotal...")
    ip_results = []
    for ip in TEST_IPS:
        print(f" Проверяю {ip}...")
        result = check_ip_virustotal(ip)
        if result:
            ip_results.append(result)
    print()

    ip_results_df = pd.DataFrame(ip_results)

    print(" Поиск уязвимостей через Vulners...")
    vulnerabilities = search_vulnerabilities_vulners("Apache", max_results=15)
    print(f" Найдено уязвимостей: {len(vulnerabilities)}")
    print()
    vuln_df = pd.DataFrame(vulnerabilities)

    print(" Загрузка логов Suricata...")
    logs_df = load_suricata_logs()
    print()

    print(" Этап 2: Анализ данных...")
    print()

    ip_threats = analyze_ip_threats(ip_results_df)
    vuln_threats = analyze_vulnerabilities(vuln_df)
    suricata_threats = analyze_suricata_logs(logs_df)

    print("Этап 3: Формирование отчёта...")
    generate_report(ip_threats, vuln_threats, suricata_threats,
                    ip_results_df, vuln_df, logs_df)
    print()

    print(" Этап 4: Создание визуализации...")
    create_visualization(vuln_df)
    print()

    print("=" * 60)
    print("✅ АНАЛИЗ ЗАВЕРШЁН")
    print(f"Всего угроз обнаружено: {len(ip_threats) + len(vuln_threats) + len(suricata_threats)}")
    print("Файлы созданы: threat_report.json, *.csv, vulnerability_analysis.png")
    print("=" * 60)


if __name__ == "__main__":
    main()
