FROM python:3-slim

WORKDIR /home/aleksi/Code/ebpf/flask

COPY flask/app/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY flask/app app

EXPOSE 5000
CMD sleep 10s && flask --app app run -h 0.0.0.0
