# LimeSurvey for integration tests of the plugin. Not for production use.
ARG PHP=8.3
FROM mirror.gcr.io/library/php:${PHP}-apache
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpng-dev libjpeg62-turbo-dev libfreetype6-dev libzip-dev libicu-dev libpq-dev \
 && docker-php-ext-configure gd --with-freetype --with-jpeg \
 && docker-php-ext-install -j"$(nproc)" pdo_mysql pdo_pgsql gd zip intl \
 && rm -rf /var/lib/apt/lists/*
# The LimeSurvey source archive (GitHub tag archive), prepared by run.sh
ARG LS_ARCHIVE
COPY $LS_ARCHIVE /tmp/limesurvey.tar.gz
RUN tar xzf /tmp/limesurvey.tar.gz -C /var/www/html --strip-components=1 \
 && rm /tmp/limesurvey.tar.gz \
 && chown -R www-data:www-data /var/www/html/tmp /var/www/html/upload /var/www/html/application/config
COPY config.php /var/www/html/application/config/config.php
RUN chown www-data:www-data /var/www/html/application/config/config.php
COPY db.php /usr/local/share/ksa/db.php
