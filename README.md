# Anomaly Detection Pipeline

## Setup
```bash
pip install -r requirements.txt
export OPENAI_API_KEY=sk-...
```

## Execution

1. **Training (One-time step):**
```bash
# place newfile.csv in data/
python train.py --input data/newfile.csv
```

2. **CLI Inference:**
```bash
python pipeline.py --input data/your_logs.log
python pipeline.py --input data/your_logs.log --no-llm
```

3. **Start API Server:**
```bash
python app.py
python app.py --no-llm --port 5001
```

4. **API Requests:**
```bash
curl -X POST http://localhost:5000/analyze -F "file=@data/your_logs.log"
curl "http://localhost:5000/results/anomalies?severity=Critical"
curl http://localhost:5000/results/summary
```
