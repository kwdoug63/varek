FROM public.ecr.aws/docker/library/python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
WORKDIR /app
COPY . .
# every version and hash pinned (requirements.in, compiled)
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
CMD ["opentelemetry-instrument", "python", "main.py"]
