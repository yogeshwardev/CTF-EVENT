FROM python:3.12-slim
WORKDIR /srv
COPY services.py /srv/services.py
RUN chmod 700 /srv/services.py
EXPOSE 21 22 23 80 3306
CMD ["python3", "-u", "/srv/services.py"]
