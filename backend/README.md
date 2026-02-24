# Y3ON 분석 API (백엔드)

Trivy + Semgrep 스캔 후 RF/CatBoost + OpenAI 보고서를 생성하는 FastAPI 서버입니다.

## 요구 사항

- Python 3.10+
- Docker (Trivy, Semgrep 실행용)
- (선택) OpenAI API 키 — AI 보고서 생성 시
- (선택) RF/CatBoost 모델 파일 — AI 위험도 예측 시

## 설치 및 실행

```bash
cd backend
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

## 환경 변수 (선택)

| 변수 | 설명 |
|------|------|
| `OPENAI_API_KEY` | OpenAI API 키. 없으면 RF/CatBoost 보고서 생략 |
| `RF_MODEL_PATH` | Random Forest 모델 경로 (`.joblib`). 없으면 RF 단계 생략 |
| `CATBOOST_MODEL_PATH` | CatBoost 모델 경로 (`.cbm`). 없으면 CatBoost 단계 생략 |

모델이 없어도 Trivy + Semgrep 통합 결과와 findings는 그대로 반환됩니다.

## API

- `POST /api/analyze/github` — Body: `{ "url": "https://github.com/..." }`
- `POST /api/analyze/local` — Form: `file` (업로드 파일)
- `GET /api/health` — 서버 상태 확인

## Docker 이미지

최초 실행 전 다음 이미지가 필요합니다.

```bash
docker pull aquasec/trivy:latest
docker pull returntocorp/semgrep
```
