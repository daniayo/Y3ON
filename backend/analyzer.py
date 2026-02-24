# backend/analyzer.py - Trivy/Semgrep 통합 및 AI 분석 (반환값 위주로 동작)
import json
import subprocess
import pandas as pd
import os
import requests
from openai import OpenAI

# 모델 경로는 환경 변수로 (없으면 RF/CatBoost 단계 생략)
RF_MODEL_PATH = os.environ.get("RF_MODEL_PATH")
CATBOOST_MODEL_PATH = os.environ.get("CATBOOST_MODEL_PATH")


def download_github_file(github_url, temp_dir="temp_scan"):
    """GitHub 파일 다운로드. 성공 시 (절대경로, None), 실패 시 (None, 오류 메시지) 반환."""
    raw_url = None
    if "raw.githubusercontent.com" in github_url:
        raw_url = github_url.strip()
    elif "github.com" in github_url and "/blob/" in github_url:
        raw_url = github_url.replace("github.com", "raw.githubusercontent.com").replace("/blob/", "/")
    else:
        return None, "URL 형식이 올바르지 않습니다. GitHub 파일 주소는 .../blob/브랜치/파일경로 형식이어야 합니다. (예: https://github.com/user/repo/blob/main/package.json)"
    if not os.path.exists(temp_dir):
        os.makedirs(temp_dir)
    filename = raw_url.split("/")[-1].split("?")[0] or "downloaded_file"
    save_path = os.path.join(temp_dir, filename)
    try:
        response = requests.get(raw_url, timeout=30)
        response.raise_for_status()
        with open(save_path, "wb") as f:
            f.write(response.content)
        return os.path.abspath(save_path), None
    except requests.exceptions.HTTPError as e:
        if e.response.status_code == 404:
            return None, "파일을 찾을 수 없습니다(404). 저장소가 비공개이거나 경로가 잘못되었을 수 있습니다."
        return None, f"HTTP 오류({e.response.status_code}). 저장소/파일이 공개인지 확인하세요."
    except requests.exceptions.Timeout:
        return None, "다운로드 시간이 초과되었습니다. 네트워크를 확인한 뒤 다시 시도하세요."
    except requests.exceptions.RequestException as e:
        return None, f"다운로드 실패: {str(e)}"
    except Exception as e:
        return None, f"다운로드 중 오류: {str(e)}"


def run_command(cmd):
    """실행 후 (JSON 파싱 결과, None) 또는 (None, 에러메시지) 반환."""
    try:
        run_result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=300)
        text = (run_result.stdout or "").strip()
        if not text:
            err = (run_result.stderr or "").strip() or f"exit code {run_result.returncode}"
            return None, err
        return json.loads(text), None
    except json.JSONDecodeError:
        return None, (run_result.stderr or "").strip() or "JSON 파싱 실패"
    except subprocess.TimeoutExpired:
        return None, "실행 시간 초과(300초)"
    except Exception as e:
        return None, str(e)


def _normalize_github_repo_url(url):
    """GitHub URL에서 /tree/브랜치, /blob/... 제거 후 저장소 URL만 반환. (repo_url, branch 또는 None)"""
    s = (url or "").strip()
    if "github.com" not in s:
        return s, None
    if "/tree/" in s:
        base = s.split("/tree/")[0]
        branch = s.split("/tree/")[1].split("/")[0].split("?")[0]
        return base.rstrip("/"), branch or None
    if "/blob/" in s:
        return s.split("/blob/")[0].rstrip("/"), None
    return s.rstrip("/"), None


def run_trivy_local(target_path):
    abs_path = os.path.abspath(target_path)
    folder_path = os.path.dirname(abs_path)
    filename = os.path.basename(abs_path)
    folder_path = folder_path.replace("\\", "/")
    container_mount = "/scan_target"
    cmd = [
        "docker", "run", "--rm", "-v", f"{folder_path}:{container_mount}",
        "aquasec/trivy:latest", "fs", "-f", "json", "--scanners", "vuln,secret,misconfig",
        f"{container_mount}/{filename}",
    ]
    data, err = run_command(cmd)
    return data


def run_trivy_github(repo_url):
    repo_url, _ = _normalize_github_repo_url(repo_url)
    cmd = [
        "docker", "run", "--rm",
        "aquasec/trivy:latest", "repo", repo_url, "-f", "json", "-q",
    ]
    data, err = run_command(cmd)
    return data, err


def run_semgrep_local(target_path):
    abs_path = os.path.abspath(target_path)
    folder_path = os.path.dirname(abs_path)
    folder_path = folder_path.replace("\\", "/")
    filename = os.path.basename(abs_path)
    cmd = [
        "docker", "run", "--rm",
        "-v", f"{folder_path}:/src",
        "returntocorp/semgrep",
        "semgrep", "--config=auto", "--json", f"/src/{filename}",
    ]
    data, err = run_command(cmd)
    return data


def run_semgrep_github(repo_url):
    repo_url, branch = _normalize_github_repo_url(repo_url)
    branch_arg = f"-b {branch}" if branch else ""
    clone_cmd = f"git clone --depth 1 {branch_arg} {repo_url} /tmp/repo".strip().replace("  ", " ")
    cmd = [
        "docker", "run", "--rm",
        "returntocorp/semgrep",
        "sh", "-c", f"{clone_cmd} && semgrep --config=auto --json /tmp/repo",
    ]
    data, err = run_command(cmd)
    return data, err


def get_epss_score(cve_id):
    if not cve_id or cve_id == "N/A":
        return None
    url = f"https://api.first.org/data/v1/epss?cve={cve_id}"
    try:
        response = requests.get(url, timeout=5)
        data = response.json()
        if data.get("status") == "OK" and data.get("data"):
            return float(data["data"][0]["epss"])
        return None
    except Exception:
        return None


def in_cisa_kev_list(cve_id):
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        response = requests.get(url, timeout=5)
        response.raise_for_status()
        data = response.json()
        kev_cves = {v.get("cveID") for v in data.get("vulnerabilities", [])}
        return 1 if cve_id in kev_cves else 0
    except Exception:
        return 0


def trivy_analyze_data(trivy_data):
    extracted_list = []
    if not trivy_data or not isinstance(trivy_data, dict):
        return pd.DataFrame()
    results = trivy_data.get("Results") or []
    for res in results:
        vulns = res.get("Vulnerabilities") if isinstance(res, dict) else None
        if not vulns:
            continue
        for vuln in vulns:
            cve_id = vuln.get("VulnerabilityID", "N/A")
            severity = vuln.get("Severity", "Unknown")
            cvss_score = None
            cvss_data = vuln.get("CVSS", {})
            if "nvd" in cvss_data and "V3Score" in cvss_data["nvd"]:
                cvss_score = cvss_data["nvd"]["V3Score"]
            elif "redhat" in cvss_data and "V3Score" in cvss_data["redhat"]:
                cvss_score = cvss_data["redhat"]["V3Score"]
            epss_score = get_epss_score(cve_id)
            description = vuln.get("Description", "Unknown")
            is_in_kev_list = in_cisa_kev_list(cve_id)
            extracted_list.append({
                "CVE_ID": cve_id,
                "Severity": severity,
                "CVSS": cvss_score,
                "EPSS": epss_score,
                "KEV": is_in_kev_list,
                "Trivy_description": description,
            })
    return pd.DataFrame(extracted_list)


def semgrep_analyze_data(semgrep_data):
    extracted_list = []
    if not semgrep_data:
        return pd.DataFrame()
    for res in semgrep_data.get("results", []):
        extra = res.get("extra") or {}
        metadata = extra.get("metadata") or {}
        extracted_list.append({
            "label": res.get("check_id", ""),
            "file_path": res.get("path", ""),
            "vul_code_start": res.get("start", ""),
            "vul_code_end": res.get("end", ""),
            "cwe": metadata.get("cwe", ""),
            "owasp": metadata.get("owasp", ""),
            "likelihood": metadata.get("likelihood", ""),
            "impact": metadata.get("impact", ""),
            "confidence": metadata.get("confidence", ""),
            "severity": extra.get("severity", ""),
            "Semgrep_description": extra.get("message", ""),
        })
    for error in semgrep_data.get("errors", []):
        extracted_list.append({
            "label": error.get("type", "Error"),
            "file_path": "",
            "vul_code_start": "",
            "vul_code_end": "",
            "cwe": "", "owasp": "", "likelihood": "", "impact": "", "confidence": "",
            "severity": "",
            "Semgrep_description": error.get("long_msg") or error.get("message", ""),
        })
    return pd.DataFrame(extracted_list)


def integrate_data(trivy_df, semgrep_df):
    trivy_list = trivy_df.to_dict(orient="records")
    semgrep_list = semgrep_df.to_dict(orient="records")
    integrated_list = []
    for item in trivy_list:
        integrated_list.append({
            "Tool_Type": "Trivy",
            "CVE_or_Label": item.get("CVE_ID"),
            "Severity": item.get("Severity"),
            "Description": item.get("Trivy_description"),
            "CVSS": item.get("CVSS"),
            "EPSS": item.get("EPSS"),
            "KEV": item.get("KEV"),
            "CWE": None, "OWASP": None, "Likelihood": None, "Impact": None, "Confidence": None,
            "File_path": None, "Vul_code_start": None, "Vul_code_end": None,
        })
    for item in semgrep_list:
        integrated_list.append({
            "Tool_Type": "Semgrep",
            "CVE_or_Label": item.get("label"),
            "Severity": item.get("severity"),
            "Description": item.get("Semgrep_description"),
            "CVSS": None, "EPSS": None, "KEV": None,
            "CWE": item.get("cwe"), "OWASP": item.get("owasp"),
            "Likelihood": item.get("likelihood"), "Impact": item.get("impact"),
            "Confidence": item.get("confidence"),
            "File_path": item.get("file_path"),
            "Vul_code_start": item.get("vul_code_start"),
            "Vul_code_end": item.get("vul_code_end"),
        })
    return pd.DataFrame(integrated_list)


def _normalize_severity(s):
    if not s:
        return "UNKNOWN"
    u = str(s).upper()
    if u in ("CRITICAL", "ERROR"):
        return "CRITICAL"
    if u in ("HIGH", "WARNING"):
        return "HIGH"
    if u == "MEDIUM":
        return "MEDIUM"
    if u == "LOW":
        return "LOW"
    return u if u else "UNKNOWN"


def findings_to_ui(findings_df, severity_override=None):
    """통합 DataFrame을 대시보드용 findings 리스트로 변환."""
    if findings_df is None or findings_df.empty:
        return []
    out = []
    for i, row in findings_df.iterrows():
        sev = _normalize_severity(row.get("Severity") or row.get("RF_Severity") or row.get("Predicted_Label"))
        if sev in ("CRITICAL", "ERROR"):
            ui_sev = "critical"
        elif sev in ("HIGH", "WARNING"):
            ui_sev = "high"
        elif sev == "MEDIUM":
            ui_sev = "medium"
        elif sev == "LOW":
            ui_sev = "low"
        else:
            ui_sev = "info"
        title = str(row.get("CVE_or_Label", "")) or row.get("Tool_Type", "Finding")
        desc = str(row.get("Description", ""))
        if row.get("File_path"):
            desc = f"[{row.get('File_path')}] {desc}"
        out.append({
            "id": i + 1,
            "title": title,
            "severity": ui_sev,
            "description": desc,
            "tool": row.get("Tool_Type", ""),
            "file_path": row.get("File_path") or "",
        })
    return out


def run_rf_openai(analyzed_data, api_key):
    """RF + OpenAI 보고서 생성. 실패 시 None 반환."""
    if not RF_MODEL_PATH or not os.path.isfile(RF_MODEL_PATH):
        return None, None
    try:
        import joblib
        artifacts = joblib.load(RF_MODEL_PATH)
        detector = artifacts["detector"]
        label_encoder = artifacts["label_encoder"]
        severity_table = artifacts.get("severity_table", {})
    except Exception:
        return None, None

    client = OpenAI(api_key=api_key)
    descriptions = analyzed_data["Description"].astype(str).tolist()
    safe_descriptions = [d.replace("\n", " ")[:8000] for d in descriptions]
    try:
        response = client.embeddings.create(input=safe_descriptions, model="text-embedding-3-small")
        embeddings = [item.embedding for item in response.data]
    except Exception:
        return None, None

    pred_idxs = detector.predict(embeddings)
    labels = label_encoder.inverse_transform(pred_idxs)
    severities = [severity_table.get(l, "UNKNOWN") for l in labels]
    analyzed_data = analyzed_data.copy()
    analyzed_data["RF_Label"] = labels
    analyzed_data["RF_Severity"] = severities

    unique_severities = set(severities)
    if "CRITICAL" in unique_severities or "ERROR" in unique_severities:
        severity = "CRITICAL"
    elif "HIGH" in unique_severities or "WARNING" in unique_severities:
        severity = "HIGH"
    elif "MEDIUM" in unique_severities:
        severity = "MEDIUM"
    elif "LOW" in unique_severities:
        severity = "LOW"
    else:
        severity = "SAFE"

    cols = ["CVE_or_Label", "CWE", "OWASP", "Description", "File_path", "Vul_code_start", "Vul_code_end", "RF_Label", "RF_Severity"]
    existing = [c for c in cols if c in analyzed_data.columns]
    filtered = analyzed_data[existing].to_json(orient="records", force_ascii=False)
    prompt = f"보안 전문가로서 탐지 결과인 {filtered}에 대한 정밀 보고서를 작성하세요.\n\n보고서 구성:\n1. 위험도 평가: {severity} 등급 원인 및 비즈니스 영향\n2. 기술적 분석: 근본 원인 분석\n3. 대응 단계: 조치 사항 및 방지 대책"
    try:
        resp = client.chat.completions.create(
            model="gpt-4o",
            messages=[
                {"role": "system", "content": "보안 컨설팅 전문가로서 객관적이고 직설적인 정보를 전달하십시오."},
                {"role": "user", "content": prompt},
            ],
        )
        report = resp.choices[0].message.content
        return f"[분석 결과] 위험도: {severity}\n\n" + report, severity
    except Exception:
        return None, severity


def run_catboost_openai(analyzed_data, api_key):
    """CatBoost + OpenAI 보고서 생성. 실패 시 None 반환."""
    if not CATBOOST_MODEL_PATH or not os.path.isfile(CATBOOST_MODEL_PATH):
        return None, None
    try:
        from catboost import CatBoostClassifier
        model = CatBoostClassifier()
        model.load_model(CATBOOST_MODEL_PATH)
    except Exception:
        return None, None

    num_features = ["CVSS", "EPSS"]
    cat_features = ["KEV", "Likelihood", "Impact", "Confidence"]
    for feat in num_features:
        analyzed_data[feat] = pd.to_numeric(analyzed_data[feat], errors="coerce").fillna(-1)
    for feat in cat_features:
        analyzed_data[feat] = analyzed_data[feat].astype(str).fillna("None")
    feature_names = num_features + cat_features
    X = analyzed_data[feature_names]

    try:
        preds_class = model.predict(X)
        preds_proba = model.predict_proba(X)
    except Exception:
        return None, None

    analyzed_data = analyzed_data.copy()
    analyzed_data["Predicted_Class"] = preds_class
    analyzed_data["Critical_Probability"] = preds_proba[:, 3]
    reverse_severity_map = {3: "CRITICAL", 2: "HIGH", 1: "MEDIUM", 0: "LOW"}
    analyzed_data["Predicted_Label"] = analyzed_data["Predicted_Class"].map(reverse_severity_map)
    target_risk = analyzed_data[analyzed_data["Predicted_Class"] >= 2]
    top_risks = target_risk.sort_values(by="Critical_Probability", ascending=False).head(5)

    unique_severities = set(analyzed_data["Predicted_Class"])
    if 3 in unique_severities:
        severity = "CRITICAL"
    elif 2 in unique_severities:
        severity = "HIGH"
    elif 1 in unique_severities:
        severity = "MEDIUM"
    elif 0 in unique_severities:
        severity = "LOW"
    else:
        severity = "SAFE"

    client = OpenAI(api_key=api_key)
    if top_risks.empty:
        analysis_data_json = "No critical vulnerabilities detected."
    else:
        cols = ["CVE_or_Label", "CWE", "OWASP", "Description", "File_path", "Vul_code_start", "Vul_code_end", "Predicted_Label", "Critical_Probability"]
        analysis_data_json = json.dumps(top_risks[cols].to_dict(orient="records"), indent=2)

    system_prompt = """당신은 사이버 보안 전문가이자 시큐어 코딩 컨설턴트입니다.
사용자가 제공하는 JSON 데이터는 CatBoost 머신러닝 모델이 탐지한 '고위험 취약점' 목록입니다.
이 데이터를 바탕으로 다음 내용을 포함한 보안 보고서를 작성하세요.
1. **종합 취약도 평가**: 탐지된 취약점들의 전반적인 심각성 요약. 종합 취약도를 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW' 중 하나로 제시
2. **주요 취약점 위치**: 가장 치명적인 취약점이 발견된 파일 경로와 코드 라인 분석.
3. **상세 조치 가이드**: 각 주요 취약점에 대해 개발자가 코드를 어떻게 수정해야 하는지 구체적인 예시(Mitigation) 제공.
4. **보안 권고 사항**: 향후 유사한 문제를 방지하기 위한 일반적인 보안 전략.
결과는 한국어로 전문적이고 간결하게 작성해주세요."""
    user_prompt = f"다음은 머신러닝 모델이 분석한 취약점 데이터입니다:\n\n{analysis_data_json}\n\n위 데이터를 분석하여 보안 보고서를 작성해 주세요."
    try:
        response = client.chat.completions.create(
            model="gpt-4o",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.3,
        )
        report = response.choices[0].message.content
        return f"[분석 결과] 위험도: {severity}\n\n" + report, severity
    except Exception:
        return None, severity


def run_full_analysis(source_type, source_value, api_key=None):
    """
    source_type: "github" | "local_path"
    source_value: GitHub URL 또는 로컬 파일/디렉터리 경로
    api_key: OpenAI API 키 (선택, 없으면 AI 보고서 생략)
    반환: { success, site, analyzedAt, severity, findings, rf_report, catboost_report, error }
    """
    import traceback
    from datetime import datetime
    result = {
        "success": False,
        "site": source_value,
        "analyzedAt": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "severity": None,
        "findings": [],
        "rf_report": None,
        "catboost_report": None,
        "summary": "",
        "error": None,
    }
    try:
        api_key = api_key or os.environ.get("OPENAI_API_KEY")

        json_trivy = None
        json_semgrep = None
        scan_path = source_value

        err_trivy, err_semgrep = None, None
        if source_type == "github":
            if "/blob/" in source_value or "raw.githubusercontent.com" in source_value:
                scan_path, download_err = download_github_file(source_value)
                if not scan_path:
                    result["error"] = f"GitHub 파일 다운로드 실패. {download_err or '알 수 없는 오류'}"
                    return result
                json_trivy = run_trivy_local(scan_path)
                json_semgrep = run_semgrep_local(scan_path)
            else:
                json_trivy, err_trivy = run_trivy_github(source_value)
                json_semgrep, err_semgrep = run_semgrep_github(source_value)
        elif source_type == "local_path":
            if not os.path.exists(scan_path):
                result["error"] = "지정한 경로가 존재하지 않습니다."
                return result
            json_trivy = run_trivy_local(scan_path)
            json_semgrep = run_semgrep_local(scan_path)

        if not json_trivy and not json_semgrep:
            err_parts = []
            full_err = ""
            if err_trivy:
                first_line = (err_trivy.split("\n")[0] or err_trivy).strip()[:400]
                err_parts.append(f"Trivy: {first_line}")
                full_err += err_trivy
            if err_semgrep:
                first_line = (err_semgrep.split("\n")[0] or err_semgrep).strip()[:400]
                err_parts.append(f"Semgrep: {first_line}")
                full_err += " " + err_semgrep
            raw_err = " | ".join(err_parts) if err_parts else ""
            if raw_err and ("Cannot connect to the Docker daemon" in raw_err or "docker daemon" in full_err.lower() or "docker: command not found" in raw_err.lower()):
                result["error"] = "Docker가 필요합니다. Docker Desktop을 켠 뒤, 백엔드를 터미널에서 직접 실행하세요: cd backend && ./venv/bin/python -m uvicorn main:app --reload --port 8000"
            elif full_err and ("repository not found" in full_err.lower() or "authentication required" in full_err.lower()):
                result["error"] = "저장소를 찾을 수 없거나 비공개입니다. 비공개 저장소는 GitHub 토큰 등 인증이 필요합니다. 공개 저장소 URL인지 확인하세요."
            else:
                result["error"] = raw_err or "Trivy/Semgrep 스캔 실패. Docker 실행 여부와 이미지(docker pull aquasec/trivy:latest, returntocorp/semgrep)를 확인하세요."
            return result

        trivy_df = trivy_analyze_data(json_trivy) if json_trivy else pd.DataFrame()
        semgrep_df = semgrep_analyze_data(json_semgrep) if json_semgrep else pd.DataFrame()
        if trivy_df.empty and semgrep_df.empty:
            # 스캔은 성공했으나 발견된 취약점 없음 → 성공으로 반환
            result["success"] = True
            result["findings"] = []
            result["summary"] = "분석 완료. 발견된 취약점이 없습니다."
            result["severity"] = "NONE"
            result["executive_summary"] = "Trivy·Semgrep 스캔 결과, 해당 대상에서 취약점이 발견되지 않았습니다."
            result["no_findings_report"] = (
                "AI 분석 보고서: 취약점 발견 없음\n\n"
                "Trivy(의존성·설정·시크릿)와 Semgrep(정적 코드) 스캔 결과, 해당 대상에서 취약점이 발견되지 않았습니다.\n\n"
                "권장 사항: 정기적으로 재스캔하고, 의존성 업데이트 시 패키지 변경 이력을 확인하세요."
            )
            return result

        integrated = integrate_data(trivy_df, semgrep_df)
        result["findings"] = findings_to_ui(integrated)
        result["summary"] = f"Trivy {len(trivy_df)}건, Semgrep {len(semgrep_df)}건 통합 분석 완료."

        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in result["findings"]:
            sev = f.get("severity", "info")
            if sev in severity_counts:
                severity_counts[sev] += 1
        result["severity_counts"] = severity_counts

        total = len(result["findings"])
        c, h, m, l, i = severity_counts["critical"], severity_counts["high"], severity_counts["medium"], severity_counts["low"], severity_counts["info"]
        if c or h:
            result["executive_summary"] = f"총 {total}건의 취약점이 탐지되었습니다. 치명적 {c}건, 높음 {h}건, 중간 {m}건, 낮음 {l}건, 정보 {i}건입니다. 치명·높음 항목을 우선 조치하시기 바랍니다."
        elif total:
            result["executive_summary"] = f"총 {total}건의 취약점이 탐지되었습니다. 위험도: 중간 {m}건, 낮음 {l}건, 정보 {i}건. 아래 상세 목록을 확인하여 순차적으로 조치하시기 바랍니다."
        else:
            result["executive_summary"] = "탐지된 취약점이 없습니다."

        severity_used = None
        if api_key and not integrated.empty:
            rf_report, sev_rf = run_rf_openai(integrated.copy(), api_key)
            if rf_report:
                result["rf_report"] = rf_report
                severity_used = sev_rf
            cb_report, sev_cb = run_catboost_openai(integrated.copy(), api_key)
            if cb_report:
                result["catboost_report"] = cb_report
                if not severity_used:
                    severity_used = sev_cb
        if severity_used:
            result["severity"] = severity_used
        else:
            sevs = integrated["Severity"].dropna().astype(str).str.upper()
            if sevs.empty:
                result["severity"] = "UNKNOWN"
            elif (sevs == "CRITICAL").any():
                result["severity"] = "CRITICAL"
            elif (sevs == "HIGH").any():
                result["severity"] = "HIGH"
            elif (sevs == "MEDIUM").any():
                result["severity"] = "MEDIUM"
            else:
                result["severity"] = "LOW"

        result["success"] = True
        return result
    except Exception as e:
        result["error"] = f"서버 오류: {str(e)}"
        result["_traceback"] = traceback.format_exc()  # 디버깅용, 클라이언트에 노출 시 제거
        return result
