#include "tema1.h"

#include "util.h"

user_info user_infos[10];
int user_count = 0;

void handle_request(char tokens[][50], CLIENT *clnt) {
    char *id = calloc(50, sizeof(char));
    strcpy(id, tokens[0]);

    // request authorization
    char *request_token = calloc(50, sizeof(char));
    strcpy(request_token, *req_authorization_1(&id, clnt));

    if (!strcmp(request_token, "USER_NOT_FOUND")) {
        printf("%s\n", request_token);
        free(id);
        free(request_token);

        return;
    }

    // approve request token
    char *signed_request_token = calloc(50, sizeof(char));
    strcpy(signed_request_token, *approve_request_token_1(&request_token, clnt));

    // request access
    char *access_token = calloc(50, sizeof(char));
    req_access_token_params params;
    params.token = calloc(50, sizeof(char));
    strcpy(params.token, request_token);
    params.id = calloc(50, sizeof(char));
    strcpy(params.id, id);
    params.type = tokens[2][0] - '0';

    strcpy(access_token, *req_access_token_1(&params, clnt));

    if (!strcmp(access_token, "REQUEST_DENIED")) {
        printf("REQUEST_DENIED\n");
        free(id);
        free(request_token);
        free(signed_request_token);
        free(access_token);
        free(params.token);
        free(params.id);
        return;
    }

    printf("%s -> %s\n", request_token, access_token);

    int idx = user_count;

    for (int i = 0; i < user_count; i++) {
        if (!strcmp(user_infos[i].id, tokens[0])) {
            idx = i;
            break;
        }
    }

    // add user to database
    if (params.type == 1) {
        char tmp[50];
        strcpy(tmp, access_token);

        char *pch = strtok(tmp, ",");
        strcpy(user_infos[idx].access_token, pch);

        pch = strtok(NULL, ",");
        strcpy(user_infos[idx].refresh_token, pch);
        user_infos[idx].auto_refresh = 1;
    } else {
        strcpy(user_infos[idx].access_token, access_token);
        user_infos[idx].auto_refresh = 0;
    }

    strcpy(user_infos[idx].id, tokens[0]);
    strcpy(user_infos[idx].request_token, request_token);

    if (idx == user_count)
        user_count++;

    // cleanup resources
    free(id);
    free(request_token);
    free(signed_request_token);
    free(access_token);
    free(params.token);
    free(params.id);
}

void handle_action(char tokens[][50], CLIENT *clnt) {
    validate_delegated_action_params params;
    params.operation = calloc(10, sizeof(char));
    params.resource = calloc(10, sizeof(char));
    params.token = calloc(16, sizeof(char));

    strcpy(params.operation, tokens[1]);
    strcpy(params.resource, tokens[2]);

    int idx = -1;

    for (int i = 0; i < user_count; i++) {
        if (strcmp(tokens[0], user_infos[i].id)) {
            continue;
        }

        strcpy(params.token, user_infos[i].access_token);
        idx = i;
        break;
    }

    if (idx == -1) {
        strcpy(params.token, "invalid_token");
    }

    char result[50];
    strcpy(result, *validate_delegated_action_1(&params, clnt));

    if (!strcmp(result, "TOKEN_EXPIRED") && user_infos[idx].auto_refresh) {
        // refresh token and try again
        refresh_token_params refresh_params;
        refresh_params.access_token = calloc(50, sizeof(char));
        refresh_params.refresh_token = calloc(50, sizeof(char));

        strcpy(refresh_params.access_token, user_infos[idx].access_token);
        strcpy(refresh_params.refresh_token, user_infos[idx].refresh_token);

        strcpy(result, *refresh_token_1(&refresh_params, clnt));

        char *pch = strtok(result, ",");
        strcpy(user_infos[idx].access_token, pch);

        pch = strtok(NULL, ",");
        strcpy(user_infos[idx].refresh_token, pch);

        strcpy(params.token, user_infos[idx].access_token);
        strcpy(result, *validate_delegated_action_1(&params, clnt));
    }

    printf("%s\n", result);

    free(params.operation);
    free(params.token);
    free(params.resource);
}

int main(int argc, char *argv[]) {
    // create client handle
    CLIENT *clnt;

    clnt = clnt_create(argv[1], TEMA1_PROG, TEMA1_VERS, "tcp");

    if (clnt == NULL) {
        clnt_pcreateerror(argv[1]);
        exit(1);
    }

    // run commands
    FILE *commands = fopen(argv[2], "r");

    char *line = NULL;
    size_t linesize = 128;

    while (getline(&line, &linesize, commands) != EOF) {
        char tokens[3][50];

        // remove newline
        if (line[strlen(line) - 1] == '\n')
            line[strlen(line) - 1] = 0;

        char *pch = strtok(line, ",");

        for (int i = 0; i < 3; i++) {
            strcpy(tokens[i], pch);
            pch = strtok(NULL, ",");
        }

        if (!strcmp(tokens[1], "REQUEST")) {
            handle_request(tokens, clnt);
        } else {
            handle_action(tokens, clnt);
        }
    }

    fclose(commands);

    // destroy handle
    clnt_destroy(clnt);
}
