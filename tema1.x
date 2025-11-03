// structure for REQ_ACCESS_TOKEN method params
struct req_access_token_params {
    string id<>; // user id
    string token<>; // user request token (approved)
    int type; // request type (1 for auto refresh)
};

// structure for VALIDATE_DELEGATED_ACTION method params
struct validate_delegated_action_params {
    string operation<>; // action type to be executed by the server
    string resource<>; // resource to be acted upon
    string token<>; // user access token
};

// structure for REFRESH_TOKEN method params
struct refresh_token_params {
    string access_token<>; // user access token
    string refresh_token<>; // user refresh token
};

program TEMA1_PROG {
	version TEMA1_VERS {
	    // method for requesting an authorization token
		// params: string<> (user id)
		// returns: string (request token)
		string REQ_AUTHORIZATION(string<>) = 1;

        // method for requesting an access token; params explained in the struct above
        // returns an acess token as a string
		string REQ_ACCESS_TOKEN(req_access_token_params) = 2;

		// method for executing an action on the server side; params explained in the struct above
		// returns a response as a string
		string VALIDATE_DELEGATED_ACTION(validate_delegated_action_params) = 3;

		// method for approving a request tokens
		// params: string<> (request token)
		// returns signed request token
		string APPROVE_REQUEST_TOKEN(string<>) = 4;

		// method for refreshing an access token; params explained in the struct above
		// returns a string containing an access token and a refresh token separated by a comma
		string REFRESH_TOKEN(refresh_token_params) = 5;
	} = 1;
} = 123456789;
