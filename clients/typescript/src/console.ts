import * as sdk from "../generated/console/dist-cjs/index.js";
import { BadRequest, ClientBase, Forbidden, InternalError, NotFound, pageRoutes } from "./runtime.ts";

export { BadRequest, Forbidden, InternalError, NotFound };
const formErrors = [BadRequest, Forbidden, InternalError, NotFound];

/** Bind generated commands to the login gate's HTML error policy. */
export class ConsoleServiceClient extends ClientBase<sdk.ServiceInputTypes, sdk.ServiceOutputTypes, sdk.ConsoleServiceClientResolvedConfig> {
  protected readonly sdk = sdk.ConsoleServiceClient;
  protected readonly routes = pageRoutes(sdk);
  readonly approveProxyRequest = this.page(sdk.ApproveProxyRequestCommand, ...formErrors);
  readonly changeMachine = this.page(sdk.ChangeMachineCommand, BadRequest, Forbidden, InternalError);
  readonly changeSecret = this.page(sdk.ChangeSecretCommand, BadRequest, Forbidden, InternalError);
  readonly connectOauthApp = this.page(sdk.ConnectOauthAppCommand, ...formErrors);
  readonly createMachine = this.page(sdk.CreateMachineCommand, BadRequest, Forbidden, InternalError);
  readonly createSession = this.page(sdk.CreateSessionCommand, BadRequest, Forbidden, InternalError);
  readonly decideConnection = this.page(sdk.DecideConnectionCommand, BadRequest, Forbidden, InternalError);
  readonly decideSecretChange = this.page(sdk.DecideSecretChangeCommand, BadRequest, Forbidden, InternalError);
  readonly denyProxyRequest = this.page(sdk.DenyProxyRequestCommand, ...formErrors);
  readonly disconnectOauthApp = this.page(sdk.DisconnectOauthAppCommand, ...formErrors);
  readonly endSession = this.page(sdk.EndSessionCommand, ...formErrors);
  readonly finishOauthConsent = this.page(sdk.FinishOauthConsentCommand, BadRequest, InternalError);
  readonly getActivity = this.page(sdk.GetActivityCommand, BadRequest, InternalError);
  readonly getApproval = this.page(sdk.GetApprovalCommand, NotFound);
  readonly getConnection = this.page(sdk.GetConnectionCommand, NotFound);
  readonly getOverview = this.page(sdk.GetOverviewCommand);
  readonly getProxyHealth = this.page(sdk.GetProxyHealthCommand);
  readonly getSession = this.page(sdk.GetSessionCommand, NotFound);
  readonly getSessionToken = this.page(sdk.GetSessionTokenCommand, NotFound);
  readonly grantSession = this.page(sdk.GrantSessionCommand, ...formErrors);
  readonly listMachines = this.page(sdk.ListMachinesCommand);
  readonly listOauthApps = this.page(sdk.ListOauthAppsCommand);
  readonly listSessions = this.page(sdk.ListSessionsCommand);
  readonly newSession = this.page(sdk.NewSessionCommand);
  readonly revokeApprovalWindow = this.page(sdk.RevokeApprovalWindowCommand, ...formErrors);
  readonly revokeSessionGrant = this.page(sdk.RevokeSessionGrantCommand, ...formErrors);
  readonly setKillSwitch = this.page(sdk.SetKillSwitchCommand, BadRequest, Forbidden, InternalError);
  readonly setSessionExpiry = this.page(sdk.SetSessionExpiryCommand, ...formErrors);
  readonly setSessionServices = this.page(sdk.SetSessionServicesCommand, ...formErrors);
}
