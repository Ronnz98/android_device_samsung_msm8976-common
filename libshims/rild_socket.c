/*
 * Copyright (C) 2017 The LineageOS Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <uchar.h>

#define MAX_SOCKET_NAME_LENGTH 6
char rild[MAX_SOCKET_NAME_LENGTH] = "rild";

char16_t *strdup8to16(const char *s, size_t *out_len) {
    if (!s) {
        if (out_len) *out_len = 0;
        return NULL;
    }
    size_t len = strlen(s);
    char16_t *ret = (char16_t *)malloc((len + 1) * sizeof(char16_t));
    if (!ret) {
        if (out_len) *out_len = 0;
        return NULL;
    }
    for (size_t i = 0; i < len; i++) {
        ret[i] = (char16_t)(uint8_t)s[i];
    }
    ret[len] = 0;
    if (out_len) *out_len = len;
    return ret;
}

char *strndup16to8(const char16_t *s, size_t n) {
    if (!s) return NULL;
    char *ret = (char *)malloc(n + 1);
    if (!ret) return NULL;
    for (size_t i = 0; i < n; i++) {
        ret[i] = (char)(s[i] & 0xff);
    }
    ret[n] = '\0';
    return ret;
}

char *strdup16to8(const char16_t *s) {
    if (!s) return NULL;
    size_t len = 0;
    while (s[len]) len++;
    return strndup16to8(s, len);
}

