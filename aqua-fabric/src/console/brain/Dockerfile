FROM python:3.12-slim
RUN pip install --no-cache-dir anthropic==2.25.0
COPY brain.py /app/brain.py
USER 65534
CMD ["python3", "-I", "/app/brain.py"]
