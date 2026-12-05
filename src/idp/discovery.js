/**
 * Discovery + key publication, so clients can configure themselves from just
 * the issuer URL. Try opening these in your browser:
 *   http://127.0.0.1:4000/.well-known/openid-configuration
 *   http://127.0.0.1:4000/jwks
 */
import { Router } from 'express';
import { IDP } from '../config.js';
import { SCOPES } from './clients.js';
import { jwks } from './keys.js';
import { allowLabOrigin } from './cors.js';

export const discoveryRouter = Router();

discoveryRouter.get('/.well-known/openid-configuration', allowLabOrigin, (req, res) => {
  res.json({
    issuer: IDP.issuer,
    authorization_endpoint: `${IDP.issuer}/authorize`,
    token_endpoint: `${IDP.issuer}/token`,
    userinfo_endpoint: `${IDP.issuer}/userinfo`,
    jwks_uri: `${IDP.issuer}/jwks`,
    end_session_endpoint: `${IDP.issuer}/logout`,
    scopes_supported: Object.keys(SCOPES),
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code'],
    code_challenge_methods_supported: ['S256'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
    claims_supported: ['sub', 'name', 'preferred_username', 'email', 'email_verified', 'auth_time', 'nonce'],
  });
});

discoveryRouter.get('/jwks', allowLabOrigin, (req, res) => res.json(jwks));
