/* A bearer token validator plugin, loaded from disk by t_oauthbearer, as
 * an installed one would be.
 *
 * Its tokens: "mod-good" is valid for the user its "user" option names;
 * "mod-tryagain" can't be checked now; anything else is invalid.  It has
 * no result_free, so its strings must be ones that stay valid.
 */

#include "config.h"

#include <string.h>

#include <sasl.h>
#include <saslplug.h>

static int t_validate(void *glob_context __attribute__((unused)),
		      sasl_server_params_t *sparams,
		      const sasl_bearer_request_t *req,
		      sasl_bearer_result_t *res)
{
    const sasl_utils_t *utils = sparams->utils;
    const char *user = NULL;

    if (!strcmp(req->token, "mod-good")) {
	if (utils->getopt(utils->getopt_context, "tvalidator", "user",
			  &user, NULL) != SASL_OK || !user) {
	    return SASL_FAIL;
	}
	res->user = user;
	return SASL_OK;
    }
    if (!strcmp(req->token, "mod-tryagain")) {
	return SASL_TRYAGAIN;
    }
    return SASL_BADAUTH;
}

static sasl_bearer_validator_plug_t t_validator = {
    0,				/* features */
    0,				/* spare_int1 */
    NULL,			/* glob_context */
    "tvalidator",		/* name */
    NULL,			/* validator_free */
    &t_validate,		/* validate */
    NULL,			/* result_free */
    NULL,			/* spare_fptr1 */
    NULL			/* spare_fptr2 */
};

sasl_bearer_validator_init_t sasl_bearer_validator_init;

int sasl_bearer_validator_init(const sasl_utils_t *utils __attribute__((unused)),
			       int max_version, int *out_version,
			       sasl_bearer_validator_plug_t **plug,
			       const char *plugname __attribute__((unused)))
{
    if (max_version < SASL_BEARER_VALIDATOR_PLUG_VERSION) return SASL_BADVERS;
    *out_version = SASL_BEARER_VALIDATOR_PLUG_VERSION;
    *plug = &t_validator;
    return SASL_OK;
}
