FROM python:3.12-slim
RUN pip install --no-cache-dir flask==3.1.* waitress==3.0.*
WORKDIR /srv
COPY app.py /srv/app.py
COPY templates /srv/templates
EXPOSE 80
CMD ["python3", "-u", "/srv/app.py"]
