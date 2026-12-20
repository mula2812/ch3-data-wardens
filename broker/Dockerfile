FROM docker.io/library/python:3.12-slim
WORKDIR /app
COPY broker/message_auth.py .
COPY broker/broker.py broker/policy_compiler.py broker/vault.py broker/taint_dlp.py ./
EXPOSE 8080
CMD ["python", "broker.py"]
