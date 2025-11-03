#include "tema1.h"
#include "token.h"
#include "util.h"

extern int token_lifetime;
extern int user_count;
extern user_info user_infos[50];
extern FILE* approvals;
extern int resource_count;
extern char resource_names[10][50];

char **
req_authorization_1_svc(char **argp, struct svc_req *rqstp)
{
	static char * result;
	result = calloc(50, sizeof(char));

	printf("BEGIN %s AUTHZ\n", *argp);
	fflush(stdout);

	for (int i = 0; i < user_count; i++) {
	    if (strcmp(*argp, user_infos[i].id)) {
			continue;
		}

		char *token = generate_access_token(*argp);
		strcpy(result, token);
		strcpy(user_infos[i].request_token, token);

		printf("  RequestToken = %s\n", token);
		fflush(stdout);

		free(token);

		return &result;
	}

	strcpy(result, "USER_NOT_FOUND");
	return &result;
}

char **
req_access_token_1_svc(req_access_token_params *argp, struct svc_req *rqstp)
{
	static char * result;
	result = calloc(50, sizeof(char));

	for (int i = 0; i < user_count; i++) {
	    if (strcmp(argp->id, user_infos[i].id)) {
			continue;
		}

		if (!user_infos[i].approved_request) {
    		strcpy(result, "REQUEST_DENIED");
    		return &result;
		}

		char *token = generate_access_token(argp->token);
		strcpy(result, token);
		strcpy(user_infos[i].access_token, token);
		user_infos[i].token_lifetime = token_lifetime;

		printf("  AccessToken = %s\n", token);
		fflush(stdout);

		// generate refresh token
		if (argp->type == 1) {
		    free(token);
			token = generate_access_token(user_infos[i].access_token);

			user_infos[i].auto_refresh = 1;

			printf("  RefreshToken = %s\n", token);
			fflush(stdout);
			strcat(result, ",");
			strcat(result, token);
		} else {
		    user_infos[i].auto_refresh = 0;
		}

		free(token);

		return &result;
	}

	strcpy(result, "REQUEST_DENIED");
	return &result;
}

char **
refresh_token_1_svc(refresh_token_params *argp, struct svc_req *rqstp) {
    static char * result;
    result = calloc(50, sizeof(char));

   	for (int i = 0; i < user_count; i++) {
	    if (strcmp(argp->access_token, user_infos[i].access_token)) {
			continue;
		}

		printf("BEGIN %s AUTHZ REFRESH\n", user_infos[i].id);

		char *token = generate_access_token(argp->refresh_token);
		strcpy(result, token);
		strcpy(user_infos[i].access_token, token);
		user_infos[i].token_lifetime = token_lifetime;

		printf("  AccessToken = %s\n", token);
		fflush(stdout);

		free(token);
		token = generate_access_token(user_infos[i].access_token);

		user_infos[i].auto_refresh = 1;

		printf("  RefreshToken = %s\n", token);
		fflush(stdout);
		strcat(result, ",");
		strcat(result, token);

		free(token);
		break;
    }

    return &result;
}

char **
validate_delegated_action_1_svc(validate_delegated_action_params *argp, struct svc_req *rqstp)
{
	static char * result;
	result = calloc(50, sizeof(char));

	for (int i = 0; i < user_count; i++) {
	    if (strcmp(argp->token, user_infos[i].access_token)) {
			continue;
		}

		// printf("command: %s %s %s\n", argp->operation, argp->resource, argp->token);

		if (user_infos[i].token_lifetime == 0) {
		    if (!user_infos[i].auto_refresh) {
    		    printf("DENY (%s,%s,,%d)\n", argp->operation, argp->resource, user_infos[i].token_lifetime);
        		fflush(stdout);
			}

            strcpy(result, "TOKEN_EXPIRED");
    		return &result;
		}

		user_infos[i].token_lifetime--;

		// check if resource exists
		int found = 0;

		for (int j = 0; j < resource_count; j++) {
		    if (!strcmp(argp->resource, resource_names[j])) {
				found = 1;
				break;
			}
		}

		if (!found) {
    		printf("DENY (%s,%s,%s,%d)\n", argp->operation, argp->resource, argp->token, user_infos[i].token_lifetime);
    		fflush(stdout);

    		strcpy(result, "RESOURCE_NOT_FOUND");
    		return &result;
		}

		for (int j = 0; j < user_infos[i].resource_count; j++) {
		    if (strcmp(argp->resource, user_infos[i].resource_infos[j].name)) {
				continue;
			}

			if ((!strcmp(argp->operation, "READ") &&
			     strchr(user_infos[i].resource_infos[j].permissions, 'R')) ||
				(!strcmp(argp->operation, "MODIFY") &&
				 strchr(user_infos[i].resource_infos[j].permissions, 'M')) ||
				(!strcmp(argp->operation, "DELETE") &&
			     strchr(user_infos[i].resource_infos[j].permissions, 'D')) ||
				(!strcmp(argp->operation, "INSERT") &&
			     strchr(user_infos[i].resource_infos[j].permissions, 'I')) ||
				(!strcmp(argp->operation, "EXECUTE") &&
			     strchr(user_infos[i].resource_infos[j].permissions, 'X'))) {
				printf("PERMIT (%s,%s,%s,%d)\n", argp->operation, argp->resource, argp->token, user_infos[i].token_lifetime);
                fflush(stdout);

				strcpy(result, "PERMISSION_GRANTED");
				return &result;
			} else {
			    break;
			}
		}

		printf("DENY (%s,%s,%s,%d)\n", argp->operation, argp->resource, argp->token, user_infos[i].token_lifetime);
		fflush(stdout);

		strcpy(result, "OPERATION_NOT_PERMITTED");
		return &result;
	}

	printf("DENY (%s,%s,,0)\n", argp->operation, argp->resource);
	fflush(stdout);

	strcpy(result, "PERMISSION_DENIED");
	return &result;
}

char **
approve_request_token_1_svc(char **argp, struct svc_req *rqstp)
{
	static char * result;
	result = calloc(50, sizeof(char));

	for (int i = 0; i < user_count; i++) {
	    if (strcmp(user_infos[i].request_token, *argp)) {
			continue;
		}

		char *line = NULL;
		size_t linesize = 256;

		// read approvals
		getline(&line, &linesize, approvals);

        // remove newline
        line[strlen(line) - 1] = 0;

		char *pch = strtok(line, ",");
		int curr_resource = 0;

		while (pch != NULL) {
		    strcpy(user_infos[i].resource_infos[curr_resource].name, pch);

			pch = strtok(NULL, ",");
		    strcpy(user_infos[i].resource_infos[curr_resource].permissions, pch);

			pch = strtok(NULL, ",");
			curr_resource++;
		}

		user_infos[i].resource_count = curr_resource;

		// return original request token if user doesn't approve it
		if (user_infos[i].resource_infos[0].name[0] == '*') {
		    user_infos[i].approved_request = 0;
		    strcpy(result, *argp);
			return &result;
		}

		// sign and return request token
		user_infos[i].approved_request = 1;

		strcpy(result, *argp);
		result[strlen(*argp)] = '*';

		return &result;
	}

	// return original token
	strcpy(result, *argp);
	return &result;
}
