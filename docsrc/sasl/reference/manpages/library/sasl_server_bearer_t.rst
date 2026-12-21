.. saslman:: sasl_server_bearer_t(3)

.. _sasl-reference-manpages-library-sasl_server_bearer_t:


==============================================================
**sasl_server_bearer_t** - Bearer Token Validation Callback
==============================================================

Synopsis
========

.. code-block:: C

    #include <sasl/sasl.h>

    int sasl_server_bearer_t(sasl_conn_t *conn,
            void *context,
            const sasl_bearer_request_t *req,
            sasl_bearer_result_t *res)


Description
===========

.. c:function::   int sasl_server_bearer_t(sasl_conn_t *conn, void *context, const sasl_bearer_request_t *req, sasl_bearer_result_t *res)

    **sasl_server_bearer_t()** checks the :rfc:`6750` bearer token a
    client sent with a bearer-token mechanism: OAUTHBEARER
    (:rfc:`7628`) or XOAUTH2.  How is up to the application: verify a signed JWT, ask
    the authorization server (:rfc:`7662`), or look the token up.
    Register it as ``SASL_CB_SERVER_BEARER``.  A server without it
    uses the validator plugin that the ``bearer_validator`` option
    names, and without either, offers none of these mechanisms.

    :param conn: is the SASL connection context

    :param context: context from the callback record

    :param req: what the client sent.  Its members are:

        ``size``
            ``sizeof(sasl_bearer_request_t)`` as the library was
            built.
        ``mech``
            the mechanism the client used, such as ``OAUTHBEARER`` or
            ``XOAUTH2``.
        ``authzid``
            the authorization identity, or NULL if the client didn't
            send one.
        ``token``, ``tokenlen``
            the bearer token, NUL terminated, and its length.
        ``host``, ``port``
            where the client says it connected, or NULL and 0.
        ``kvpairs``
            the client's other key=value pairs, in the order sent.  The
            list ends with a NULL ``key``.

        All of it is valid only during the call.

    :param res: the verdict.  The library zeroes it and sets ``size``.
        Set:

        ``user``
            on success, the user the token was issued to.  Required.
        ``status``
            on failure, the :rfc:`6750` error code to send the client.
            NULL means ``invalid_token``.  Optional.
        ``scope``
            on failure, the space-separated scopes the token needs, or
            NULL.  Optional.

        The strings belong to the application.  Keep them valid until
        the callback is called again for the connection, or the
        connection is disposed of.

``user`` becomes the authentication identity.  The ``authzid``, or
``user`` if the client sent none, becomes the authorization identity,
and the usual proxy policy decides whether one may act as the other.

When the token is rejected, the server sends the client the
:rfc:`7628` JSON error: ``status``, ``scope``, and the
``oauthbearer_openid_configuration`` option.

For XOAUTH2, ``authzid`` is the client's ``user=`` name, and ``host``,
``port`` and ``kvpairs`` are empty.  The token's user must match the
name, under the usual proxy policy.  A rejected token's ``status`` is
sent as the matching HTTP status code: 400 for ``invalid_request``,
403 for ``insufficient_scope``, and 401 otherwise.  ``mech`` tells
the mechanisms apart.

Later versions may add members to the end of either struct.  Before
using a member added after 2.2.0, check that the struct has it::

    if (SASL_HAS_MEMBER(sasl_bearer_request_t, req, newmember))

Return Value
============

:c:macro:`SASL_OK`
    the token is valid, for ``res->user``.
:c:macro:`SASL_BADAUTH`
    the token isn't valid.  The client is sent the JSON error.
:c:macro:`SASL_TRYAGAIN`, :c:macro:`SASL_UNAVAIL`
    the token can't be checked right now.  The exchange fails without
    the JSON error.

Any other code fails the exchange.

See Also
========

:rfc:`7628`, :rfc:`6750`, :saslman:`sasl(3)`, :saslman:`sasl_callbacks(3)`,
:saslman:`sasl_errors(3)`, :saslman:`sasl_server_userdb_checkpass_t(3)`
