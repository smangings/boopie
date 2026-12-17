import * as sdk from "../generated/approval/dist-cjs/index.js";
import { BadRequest, ClientBase, Forbidden, InternalError, NotFound, pageRoutes } from "./runtime.ts";

export { BadRequest, Forbidden, InternalError, NotFound };
const formErrors = [BadRequest, Forbidden, InternalError];

/** Bind generated commands to the login gate's HTML error policy. */
export class ApprovalServiceClient extends ClientBase<sdk.ServiceInputTypes, sdk.ServiceOutputTypes, sdk.ApprovalServiceClientResolvedConfig> {
  protected readonly sdk = sdk.ApprovalServiceClient;
  protected readonly routes = pageRoutes(sdk);
  readonly approveRequest = this.page(sdk.ApproveRequestCommand, ...formErrors, NotFound);
  readonly denyRequest = this.page(sdk.DenyRequestCommand, ...formErrors, NotFound);
  readonly denyListAdd = this.page(sdk.DenyListAddCommand, ...formErrors);
  readonly denyListRemove = this.page(sdk.DenyListRemoveCommand, ...formErrors);
  readonly denyListRemovePsk = this.page(sdk.DenyListRemovePskCommand, ...formErrors);
  readonly revokeWindow = this.page(sdk.RevokeWindowCommand, BadRequest, Forbidden);
  readonly getHealth = this.page(sdk.GetHealthCommand);
  readonly getIndex = this.page(sdk.GetIndexCommand);
  readonly getRequest = this.page(sdk.GetRequestCommand, NotFound);
}
