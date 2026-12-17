FROM karql/elastalert2-server:5.0.0

ARG ELASTIC_PASSWORD
ENV ELASTIC_PASSWORD $ELASTIC_PASSWORD

ARG ENVIRONMENT
ENV ENVIRONMENT $ENVIRONMENT

ARG SLACK_WEBHOOK
ENV SLACK_WEBHOOK $SLACK_WEBHOOK

ARG SLACK_WEBHOOK_DRIFT
ENV SLACK_WEBHOOK_DRIFT $SLACK_WEBHOOK_DRIFT

ARG SLACK_WEBHOOK_WAF
ENV SLACK_WEBHOOK_WAF $SLACK_WEBHOOK_WAF

ARG SLACK_WEBHOOK_SQL
ENV SLACK_WEBHOOK_SQL $SLACK_WEBHOOK_SQL

COPY config/config.json config/config.json
COPY config/elastalert.yaml /opt/elastalert/config.yaml
COPY config/config-test.yaml /opt/elastalert/config-test.yaml
COPY rules /opt/elastalert/rules/
COPY scripts/sqli_source_ip.py /opt/elastalert/scripts/sqli_source_ip.py
RUN sudo chmod +x /opt/elastalert/scripts/sqli_source_ip.py

RUN sed -i 's@${ELASTIC_PASSWORD}@'"$ELASTIC_PASSWORD"'@g' '/opt/elastalert/config.yaml'
RUN sed -i 's@${ENVIRONMENT}@'"$ENVIRONMENT"'@g' '/opt/elastalert/config.yaml'
RUN sed -i 's@${ELASTIC_PASSWORD}@'"$ELASTIC_PASSWORD"'@g' '/opt/elastalert/config-test.yaml'
RUN sed -i 's@${ENVIRONMENT}@'"$ENVIRONMENT"'@g' '/opt/elastalert/config-test.yaml'
RUN sed -i 's@${ELASTIC_PASSWORD}@'"$ELASTIC_PASSWORD"'@g' 'config/config.json'
RUN sed -i 's@${SLACK_WEBHOOK}@'"$SLACK_WEBHOOK"'@g' /opt/elastalert/rules/*
RUN sed -i 's@${SLACK_WEBHOOK_DRIFT}@'"$SLACK_WEBHOOK_DRIFT"'@g' /opt/elastalert/rules/*
RUN sed -i 's@${SLACK_WEBHOOK_WAF}@'"$SLACK_WEBHOOK_WAF"'@g' /opt/elastalert/rules/*
RUN sed -i 's@${SLACK_WEBHOOK_SQL}@'"$SLACK_WEBHOOK_SQL"'@g' /opt/elastalert/rules/*
RUN sed -i 's@${ENVIRONMENT}@'"$ENVIRONMENT"'@g' /opt/elastalert/rules/*
