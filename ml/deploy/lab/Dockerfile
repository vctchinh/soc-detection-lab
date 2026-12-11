FROM python:3.12.3-slim@sha256:afc139a0a640942491ec481ad8dda10f2c5b753f5c969393b12480155fe15a63
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app/ml/src OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1
COPY site-packages/ /usr/local/lib/python3.12/site-packages/
RUN python -c "import sys,numpy,scipy,sklearn,joblib,threadpoolctl; assert sys.version_info[:3]==(3,12,3); assert (numpy.__version__,scipy.__version__,sklearn.__version__,joblib.__version__,threadpoolctl.__version__)==('2.2.6','1.15.3','1.6.1','1.4.2','3.6.0')"
WORKDIR /app
ENTRYPOINT ["python", "-B", "-m", "siem_ml_v2.service.main", "--config", "/app/ml/deploy/lab/config.lab.json"]
