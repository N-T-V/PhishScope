FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --create-home --uid 10001 appuser
COPY mailevidence ./mailevidence
RUN mkdir /home/appuser/data && chown -R appuser:appuser /home/appuser/data
USER appuser
ENV MAILEVIDENCE_HOME=/home/appuser/data
EXPOSE 8765
CMD ["uvicorn","mailevidence.api:app","--factory","--host","0.0.0.0","--port","8765"]
