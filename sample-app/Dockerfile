# VULN #6 — image non-pinned (pas de digest SHA)
FROM python:3.11

# VULN #7 — on tourne en root (OPA va bloquer ça)
# pas de directive USER

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# VULN #8 — exposition d'un port inutile
EXPOSE 5000
EXPOSE 22

CMD ["python", "app.py"]
