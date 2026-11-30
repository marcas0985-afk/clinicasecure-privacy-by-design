FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN mkdir -p /app/exportaciones /app/certificados /app/siem/datos \
 && chown -R app:app /app/exportaciones /app/certificados /app/siem/datos
USER 10001
EXPOSE 5000
CMD ["python", "app.py"]
