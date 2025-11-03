#pragma once

struct resource_info {
    char name[50];
    char permissions[6];
};

typedef struct resource_info resource_info;

struct user_info {
    char id[16];
    int approved_request;
    char request_token[50];
    char access_token[50];
    char refresh_token[50];
    int resource_count;
    int token_lifetime;
    int auto_refresh;
    resource_info resource_infos[10];
};

typedef struct user_info user_info;
