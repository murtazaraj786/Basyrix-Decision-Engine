from fastapi import FastAPI

app = FastAPI(title="Basyrix Decision Engine Python API")


@app.get("/health")
def health() -> dict[str, str]:
    return {"service": "python-api", "status": "ok"}
