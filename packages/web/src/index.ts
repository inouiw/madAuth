// `@madauth/web`: the client and the dialog, which registers itself as `<madauth-login>`. `./client.ts` is the
// same without the dialog (`@madauth/web/client`). `<madauth-impersonation-banner>` is for the pages that want it.
import { MadauthImpersonationBanner } from './impersonation-banner.js';
import { MadauthLogin } from './madauth-login.js';

export * from './client.js';
export { MadauthImpersonationBanner };
export {
  MadauthLogin,
  type AuthenticatorEnabledDetail,
  type ErrorDetail,
  type PasskeyAddedDetail,
  type SignedInDetail,
  type SmsEnabledDetail,
  type ConsentDecidedDetail,
  type DeviceDecidedDetail,
  type SmsFailedDetail,
} from './madauth-login.js';

if (!customElements.get('madauth-login')) {
  customElements.define('madauth-login', MadauthLogin);
}
if (!customElements.get('madauth-impersonation-banner')) {
  customElements.define('madauth-impersonation-banner', MadauthImpersonationBanner);
}
