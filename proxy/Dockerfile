FROM nginx:1.27-alpine

COPY nginx.conf /etc/nginx/nginx.conf
COPY iniciar.sh /iniciar.sh
RUN sed -i 's/\r$//' /iniciar.sh /etc/nginx/nginx.conf && chmod +x /iniciar.sh

EXPOSE 8443
ENTRYPOINT ["/iniciar.sh"]
