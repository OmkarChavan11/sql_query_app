FROM python:3.11-slim
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE 1 
ENV PYTHONUNBUFFERED 1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY ./app .

EXPOSE 80

CMD ["gunicorn" , "app:app" , "--bind", "0.0.0.0:80","--workers","4","--worker-class","uvicorn.workers.UvicornWorker"]

