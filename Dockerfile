FROM alpine:3.20 AS build
RUN apk add --no-cache build-base
WORKDIR /app
COPY server.c .
RUN gcc -O2 -Wall -Wextra -o recaman_server server.c

FROM alpine:3.20
WORKDIR /app
COPY --from=build /app/recaman_server .
COPY index.html style.css app.js ./
ENV PORT=10000
EXPOSE 10000
CMD ["./recaman_server"]
