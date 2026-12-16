FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY verifier.py .
USER nobody
ENV HOST=0.0.0.0 PORT=8765
EXPOSE 8765
CMD ["python", "-u", "verifier.py"]
