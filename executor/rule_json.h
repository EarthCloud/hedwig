#ifndef HEDWIG_RULE_JSON_H
#define HEDWIG_RULE_JSON_H

#include <json-c/json.h>
#include <string.h>

static inline struct json_object *rule_read(const char *path) {
    struct json_object *root = json_object_from_file(path);
    if (json_object_is_type(root, json_type_object)) return root;
    json_object_put(root);
    return NULL;
}

static inline struct json_object *rule_field(const struct json_object *obj, const char *key) {
    struct json_object *value = NULL;
    json_object_object_get_ex(obj, key, &value);
    return value;
}

static inline const char *rule_string(struct json_object *value) {
    if (!json_object_is_type(value, json_type_string)) return NULL;
    const char *text = json_object_get_string(value);
    return strlen(text) == (size_t)json_object_get_string_len(value) ? text : NULL;
}

static inline size_t rule_array_len(const struct json_object *value) {
    return json_object_is_type(value, json_type_array) ? json_object_array_length(value) : 0;
}

#endif
