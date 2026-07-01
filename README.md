# Basyrix Decision Engine

Polyglot starter monorepo for decision-engine services.

## Services

- `services/node-api`: Node.js + TypeScript (Express)
- `services/python-api`: Python (FastAPI)
- `services/dotnet-api`: .NET 8 Minimal API

## Quick Start

### Node API

```bash
cd services/node-api
npm install
npm run dev
```

### Python API

```bash
cd services/python-api
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8001
```

### .NET API

```bash
cd services/dotnet-api/Basyrix.DecisionEngine.Api
dotnet run --urls http://localhost:8002
```

## Tests

- Node: `npm test` in `services/node-api`
- Python: `pytest` in `services/python-api`
- .NET: `dotnet test` in `services/dotnet-api`
