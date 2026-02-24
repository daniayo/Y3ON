# backend/main.py - FastAPI 서버: GitHub/로컬 분석 API
import os
import tempfile
import shutil
import traceback
from fastapi import FastAPI, File, UploadFile, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from analyzer import run_full_analysis

app = FastAPI(title="Y3ON Security Analysis API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class GitHubAnalyzeRequest(BaseModel):
    url: str


def _safe_filename(name: str) -> str:
    """경로 조작 방지: 파일명만 사용."""
    if not name or not name.strip():
        return "uploaded_file"
    base = os.path.basename(name.strip()).strip()
    return base if base else "uploaded_file"


@app.post("/api/analyze/github")
def analyze_github(body: GitHubAnalyzeRequest):
    """GitHub URL(또는 blob 파일 URL)로 Trivy + Semgrep 분석 후 AI 보고서 생성."""
    url = (body.url or "").strip()
    if not url:
        raise HTTPException(status_code=400, detail="url이 비어 있습니다.")
    try:
        api_key = os.environ.get("OPENAI_API_KEY")
        result = run_full_analysis("github", url, api_key=api_key)
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"분석 중 오류: {str(e)}\n{traceback.format_exc()}",
        )
    result["source_type"] = "github"
    result.pop("_traceback", None)
    return result


@app.post("/api/analyze/local")
async def analyze_local(file: UploadFile = File(...)):
    """업로드한 파일로 로컬 분석. 파일을 임시 저장 후 Trivy/Semgrep 실행."""
    tmp_dir = tempfile.mkdtemp(prefix="y3on_scan_")
    try:
        safe_name = _safe_filename(file.filename or "")
        path = os.path.join(tmp_dir, safe_name)
        with open(path, "wb") as f:
            content = await file.read()
            f.write(content)
        try:
            api_key = os.environ.get("OPENAI_API_KEY")
            result = run_full_analysis("local_path", path, api_key=api_key)
        except Exception as e:
            raise HTTPException(
                status_code=500,
                detail=f"분석 중 오류: {str(e)}\n{traceback.format_exc()}",
            )
        result["site"] = file.filename or safe_name
        result["source_type"] = "local"
        result.pop("_traceback", None)
        if not result["success"] and result.get("error"):
            return result
        return result
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


@app.get("/api/health")
def health():
    return {"status": "ok"}
