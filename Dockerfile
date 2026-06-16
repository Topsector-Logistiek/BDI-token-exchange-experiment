FROM python:3.12-slim

WORKDIR /app

COPY certificates/zscaler_root.pem /etc/ssl/certs/
ENV REQUESTS_CA_BUNDLE=/etc/ssl/certs/zscaler_root.pem \
    SSL_CERT_FILE=/etc/ssl/certs/zscaler_root.pem

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY src/proxy_api.py .
COPY TRUST_REGISTER_A.json TRUST_REGISTER.json

EXPOSE 8000

CMD ["uvicorn", "proxy_api:app", "--host", "0.0.0.0", "--port", "8000"]