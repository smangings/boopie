// smithy-typescript generated code
import { createAggregatedClient } from "@smithy/core/client";
import type { HttpHandlerOptions as __HttpHandlerOptions, MetricsRecorder as __MetricsRecorder } from "@smithy/types";

import {
  type ApproveProxyRequestCommandInput,
  type ApproveProxyRequestCommandOutput,
  ApproveProxyRequestCommand,
} from "./commands/ApproveProxyRequestCommand";
import {
  type ChangeMachineCommandInput,
  type ChangeMachineCommandOutput,
  ChangeMachineCommand,
} from "./commands/ChangeMachineCommand";
import {
  type ChangeSecretCommandInput,
  type ChangeSecretCommandOutput,
  ChangeSecretCommand,
} from "./commands/ChangeSecretCommand";
import {
  type ConnectOauthAppCommandInput,
  type ConnectOauthAppCommandOutput,
  ConnectOauthAppCommand,
} from "./commands/ConnectOauthAppCommand";
import {
  type CreateMachineCommandInput,
  type CreateMachineCommandOutput,
  CreateMachineCommand,
} from "./commands/CreateMachineCommand";
import {
  type CreateSessionCommandInput,
  type CreateSessionCommandOutput,
  CreateSessionCommand,
} from "./commands/CreateSessionCommand";
import {
  type DecideConnectionCommandInput,
  type DecideConnectionCommandOutput,
  DecideConnectionCommand,
} from "./commands/DecideConnectionCommand";
import {
  type DecideSecretChangeCommandInput,
  type DecideSecretChangeCommandOutput,
  DecideSecretChangeCommand,
} from "./commands/DecideSecretChangeCommand";
import {
  type DenyProxyRequestCommandInput,
  type DenyProxyRequestCommandOutput,
  DenyProxyRequestCommand,
} from "./commands/DenyProxyRequestCommand";
import {
  type DisconnectOauthAppCommandInput,
  type DisconnectOauthAppCommandOutput,
  DisconnectOauthAppCommand,
} from "./commands/DisconnectOauthAppCommand";
import {
  type EndSessionCommandInput,
  type EndSessionCommandOutput,
  EndSessionCommand,
} from "./commands/EndSessionCommand";
import {
  type FinishOauthConsentCommandInput,
  type FinishOauthConsentCommandOutput,
  FinishOauthConsentCommand,
} from "./commands/FinishOauthConsentCommand";
import {
  type GetActivityCommandInput,
  type GetActivityCommandOutput,
  GetActivityCommand,
} from "./commands/GetActivityCommand";
import {
  type GetApprovalCommandInput,
  type GetApprovalCommandOutput,
  GetApprovalCommand,
} from "./commands/GetApprovalCommand";
import {
  type GetConnectionCommandInput,
  type GetConnectionCommandOutput,
  GetConnectionCommand,
} from "./commands/GetConnectionCommand";
import {
  type GetOverviewCommandInput,
  type GetOverviewCommandOutput,
  GetOverviewCommand,
} from "./commands/GetOverviewCommand";
import {
  type GetProxyHealthCommandInput,
  type GetProxyHealthCommandOutput,
  GetProxyHealthCommand,
} from "./commands/GetProxyHealthCommand";
import {
  type GetSessionCommandInput,
  type GetSessionCommandOutput,
  GetSessionCommand,
} from "./commands/GetSessionCommand";
import {
  type GetSessionTokenCommandInput,
  type GetSessionTokenCommandOutput,
  GetSessionTokenCommand,
} from "./commands/GetSessionTokenCommand";
import {
  type GrantSessionCommandInput,
  type GrantSessionCommandOutput,
  GrantSessionCommand,
} from "./commands/GrantSessionCommand";
import {
  type ListMachinesCommandInput,
  type ListMachinesCommandOutput,
  ListMachinesCommand,
} from "./commands/ListMachinesCommand";
import {
  type ListOauthAppsCommandInput,
  type ListOauthAppsCommandOutput,
  ListOauthAppsCommand,
} from "./commands/ListOauthAppsCommand";
import {
  type ListSessionsCommandInput,
  type ListSessionsCommandOutput,
  ListSessionsCommand,
} from "./commands/ListSessionsCommand";
import {
  type NewSessionCommandInput,
  type NewSessionCommandOutput,
  NewSessionCommand,
} from "./commands/NewSessionCommand";
import {
  type RevokeApprovalWindowCommandInput,
  type RevokeApprovalWindowCommandOutput,
  RevokeApprovalWindowCommand,
} from "./commands/RevokeApprovalWindowCommand";
import {
  type RevokeSessionGrantCommandInput,
  type RevokeSessionGrantCommandOutput,
  RevokeSessionGrantCommand,
} from "./commands/RevokeSessionGrantCommand";
import {
  type SetKillSwitchCommandInput,
  type SetKillSwitchCommandOutput,
  SetKillSwitchCommand,
} from "./commands/SetKillSwitchCommand";
import {
  type SetSessionExpiryCommandInput,
  type SetSessionExpiryCommandOutput,
  SetSessionExpiryCommand,
} from "./commands/SetSessionExpiryCommand";
import {
  type SetSessionServicesCommandInput,
  type SetSessionServicesCommandOutput,
  SetSessionServicesCommand,
} from "./commands/SetSessionServicesCommand";
import { ConsoleServiceClient } from "./ConsoleServiceClient";

const commands = {
  ApproveProxyRequestCommand,
  ChangeMachineCommand,
  ChangeSecretCommand,
  ConnectOauthAppCommand,
  CreateMachineCommand,
  CreateSessionCommand,
  DecideConnectionCommand,
  DecideSecretChangeCommand,
  DenyProxyRequestCommand,
  DisconnectOauthAppCommand,
  EndSessionCommand,
  FinishOauthConsentCommand,
  GetActivityCommand,
  GetApprovalCommand,
  GetConnectionCommand,
  GetOverviewCommand,
  GetProxyHealthCommand,
  GetSessionCommand,
  GetSessionTokenCommand,
  GrantSessionCommand,
  ListMachinesCommand,
  ListOauthAppsCommand,
  ListSessionsCommand,
  NewSessionCommand,
  RevokeApprovalWindowCommand,
  RevokeSessionGrantCommand,
  SetKillSwitchCommand,
  SetSessionExpiryCommand,
  SetSessionServicesCommand,
};

/**
 * @public
 */
export interface ConsoleServiceRequestOptions extends __HttpHandlerOptions {
  metricsRecorder?: __MetricsRecorder<unknown>;
}

export interface ConsoleService {
  /**
   * @see {@link ApproveProxyRequestCommand}
   */
  approveProxyRequest(
    args: ApproveProxyRequestCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<ApproveProxyRequestCommandOutput>;
  approveProxyRequest(
    args: ApproveProxyRequestCommandInput,
    cb: (err: any, data?: ApproveProxyRequestCommandOutput) => void
  ): void;
  approveProxyRequest(
    args: ApproveProxyRequestCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: ApproveProxyRequestCommandOutput) => void
  ): void;

  /**
   * @see {@link ChangeMachineCommand}
   */
  changeMachine(
    args: ChangeMachineCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<ChangeMachineCommandOutput>;
  changeMachine(
    args: ChangeMachineCommandInput,
    cb: (err: any, data?: ChangeMachineCommandOutput) => void
  ): void;
  changeMachine(
    args: ChangeMachineCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: ChangeMachineCommandOutput) => void
  ): void;

  /**
   * @see {@link ChangeSecretCommand}
   */
  changeSecret(
    args: ChangeSecretCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<ChangeSecretCommandOutput>;
  changeSecret(
    args: ChangeSecretCommandInput,
    cb: (err: any, data?: ChangeSecretCommandOutput) => void
  ): void;
  changeSecret(
    args: ChangeSecretCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: ChangeSecretCommandOutput) => void
  ): void;

  /**
   * @see {@link ConnectOauthAppCommand}
   */
  connectOauthApp(
    args: ConnectOauthAppCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<ConnectOauthAppCommandOutput>;
  connectOauthApp(
    args: ConnectOauthAppCommandInput,
    cb: (err: any, data?: ConnectOauthAppCommandOutput) => void
  ): void;
  connectOauthApp(
    args: ConnectOauthAppCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: ConnectOauthAppCommandOutput) => void
  ): void;

  /**
   * @see {@link CreateMachineCommand}
   */
  createMachine(
    args: CreateMachineCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<CreateMachineCommandOutput>;
  createMachine(
    args: CreateMachineCommandInput,
    cb: (err: any, data?: CreateMachineCommandOutput) => void
  ): void;
  createMachine(
    args: CreateMachineCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: CreateMachineCommandOutput) => void
  ): void;

  /**
   * @see {@link CreateSessionCommand}
   */
  createSession(
    args: CreateSessionCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<CreateSessionCommandOutput>;
  createSession(
    args: CreateSessionCommandInput,
    cb: (err: any, data?: CreateSessionCommandOutput) => void
  ): void;
  createSession(
    args: CreateSessionCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: CreateSessionCommandOutput) => void
  ): void;

  /**
   * @see {@link DecideConnectionCommand}
   */
  decideConnection(
    args: DecideConnectionCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<DecideConnectionCommandOutput>;
  decideConnection(
    args: DecideConnectionCommandInput,
    cb: (err: any, data?: DecideConnectionCommandOutput) => void
  ): void;
  decideConnection(
    args: DecideConnectionCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: DecideConnectionCommandOutput) => void
  ): void;

  /**
   * @see {@link DecideSecretChangeCommand}
   */
  decideSecretChange(
    args: DecideSecretChangeCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<DecideSecretChangeCommandOutput>;
  decideSecretChange(
    args: DecideSecretChangeCommandInput,
    cb: (err: any, data?: DecideSecretChangeCommandOutput) => void
  ): void;
  decideSecretChange(
    args: DecideSecretChangeCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: DecideSecretChangeCommandOutput) => void
  ): void;

  /**
   * @see {@link DenyProxyRequestCommand}
   */
  denyProxyRequest(
    args: DenyProxyRequestCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<DenyProxyRequestCommandOutput>;
  denyProxyRequest(
    args: DenyProxyRequestCommandInput,
    cb: (err: any, data?: DenyProxyRequestCommandOutput) => void
  ): void;
  denyProxyRequest(
    args: DenyProxyRequestCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: DenyProxyRequestCommandOutput) => void
  ): void;

  /**
   * @see {@link DisconnectOauthAppCommand}
   */
  disconnectOauthApp(
    args: DisconnectOauthAppCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<DisconnectOauthAppCommandOutput>;
  disconnectOauthApp(
    args: DisconnectOauthAppCommandInput,
    cb: (err: any, data?: DisconnectOauthAppCommandOutput) => void
  ): void;
  disconnectOauthApp(
    args: DisconnectOauthAppCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: DisconnectOauthAppCommandOutput) => void
  ): void;

  /**
   * @see {@link EndSessionCommand}
   */
  endSession(
    args: EndSessionCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<EndSessionCommandOutput>;
  endSession(
    args: EndSessionCommandInput,
    cb: (err: any, data?: EndSessionCommandOutput) => void
  ): void;
  endSession(
    args: EndSessionCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: EndSessionCommandOutput) => void
  ): void;

  /**
   * @see {@link FinishOauthConsentCommand}
   */
  finishOauthConsent(
    args: FinishOauthConsentCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<FinishOauthConsentCommandOutput>;
  finishOauthConsent(
    args: FinishOauthConsentCommandInput,
    cb: (err: any, data?: FinishOauthConsentCommandOutput) => void
  ): void;
  finishOauthConsent(
    args: FinishOauthConsentCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: FinishOauthConsentCommandOutput) => void
  ): void;

  /**
   * @see {@link GetActivityCommand}
   */
  getActivity(): Promise<GetActivityCommandOutput>;
  getActivity(
    args: GetActivityCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<GetActivityCommandOutput>;
  getActivity(
    args: GetActivityCommandInput,
    cb: (err: any, data?: GetActivityCommandOutput) => void
  ): void;
  getActivity(
    args: GetActivityCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: GetActivityCommandOutput) => void
  ): void;

  /**
   * @see {@link GetApprovalCommand}
   */
  getApproval(
    args: GetApprovalCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<GetApprovalCommandOutput>;
  getApproval(
    args: GetApprovalCommandInput,
    cb: (err: any, data?: GetApprovalCommandOutput) => void
  ): void;
  getApproval(
    args: GetApprovalCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: GetApprovalCommandOutput) => void
  ): void;

  /**
   * @see {@link GetConnectionCommand}
   */
  getConnection(
    args: GetConnectionCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<GetConnectionCommandOutput>;
  getConnection(
    args: GetConnectionCommandInput,
    cb: (err: any, data?: GetConnectionCommandOutput) => void
  ): void;
  getConnection(
    args: GetConnectionCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: GetConnectionCommandOutput) => void
  ): void;

  /**
   * @see {@link GetOverviewCommand}
   */
  getOverview(): Promise<GetOverviewCommandOutput>;
  getOverview(
    args: GetOverviewCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<GetOverviewCommandOutput>;
  getOverview(
    args: GetOverviewCommandInput,
    cb: (err: any, data?: GetOverviewCommandOutput) => void
  ): void;
  getOverview(
    args: GetOverviewCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: GetOverviewCommandOutput) => void
  ): void;

  /**
   * @see {@link GetProxyHealthCommand}
   */
  getProxyHealth(): Promise<GetProxyHealthCommandOutput>;
  getProxyHealth(
    args: GetProxyHealthCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<GetProxyHealthCommandOutput>;
  getProxyHealth(
    args: GetProxyHealthCommandInput,
    cb: (err: any, data?: GetProxyHealthCommandOutput) => void
  ): void;
  getProxyHealth(
    args: GetProxyHealthCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: GetProxyHealthCommandOutput) => void
  ): void;

  /**
   * @see {@link GetSessionCommand}
   */
  getSession(
    args: GetSessionCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<GetSessionCommandOutput>;
  getSession(
    args: GetSessionCommandInput,
    cb: (err: any, data?: GetSessionCommandOutput) => void
  ): void;
  getSession(
    args: GetSessionCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: GetSessionCommandOutput) => void
  ): void;

  /**
   * @see {@link GetSessionTokenCommand}
   */
  getSessionToken(
    args: GetSessionTokenCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<GetSessionTokenCommandOutput>;
  getSessionToken(
    args: GetSessionTokenCommandInput,
    cb: (err: any, data?: GetSessionTokenCommandOutput) => void
  ): void;
  getSessionToken(
    args: GetSessionTokenCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: GetSessionTokenCommandOutput) => void
  ): void;

  /**
   * @see {@link GrantSessionCommand}
   */
  grantSession(
    args: GrantSessionCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<GrantSessionCommandOutput>;
  grantSession(
    args: GrantSessionCommandInput,
    cb: (err: any, data?: GrantSessionCommandOutput) => void
  ): void;
  grantSession(
    args: GrantSessionCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: GrantSessionCommandOutput) => void
  ): void;

  /**
   * @see {@link ListMachinesCommand}
   */
  listMachines(): Promise<ListMachinesCommandOutput>;
  listMachines(
    args: ListMachinesCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<ListMachinesCommandOutput>;
  listMachines(
    args: ListMachinesCommandInput,
    cb: (err: any, data?: ListMachinesCommandOutput) => void
  ): void;
  listMachines(
    args: ListMachinesCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: ListMachinesCommandOutput) => void
  ): void;

  /**
   * @see {@link ListOauthAppsCommand}
   */
  listOauthApps(): Promise<ListOauthAppsCommandOutput>;
  listOauthApps(
    args: ListOauthAppsCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<ListOauthAppsCommandOutput>;
  listOauthApps(
    args: ListOauthAppsCommandInput,
    cb: (err: any, data?: ListOauthAppsCommandOutput) => void
  ): void;
  listOauthApps(
    args: ListOauthAppsCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: ListOauthAppsCommandOutput) => void
  ): void;

  /**
   * @see {@link ListSessionsCommand}
   */
  listSessions(): Promise<ListSessionsCommandOutput>;
  listSessions(
    args: ListSessionsCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<ListSessionsCommandOutput>;
  listSessions(
    args: ListSessionsCommandInput,
    cb: (err: any, data?: ListSessionsCommandOutput) => void
  ): void;
  listSessions(
    args: ListSessionsCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: ListSessionsCommandOutput) => void
  ): void;

  /**
   * @see {@link NewSessionCommand}
   */
  newSession(): Promise<NewSessionCommandOutput>;
  newSession(
    args: NewSessionCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<NewSessionCommandOutput>;
  newSession(
    args: NewSessionCommandInput,
    cb: (err: any, data?: NewSessionCommandOutput) => void
  ): void;
  newSession(
    args: NewSessionCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: NewSessionCommandOutput) => void
  ): void;

  /**
   * @see {@link RevokeApprovalWindowCommand}
   */
  revokeApprovalWindow(
    args: RevokeApprovalWindowCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<RevokeApprovalWindowCommandOutput>;
  revokeApprovalWindow(
    args: RevokeApprovalWindowCommandInput,
    cb: (err: any, data?: RevokeApprovalWindowCommandOutput) => void
  ): void;
  revokeApprovalWindow(
    args: RevokeApprovalWindowCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: RevokeApprovalWindowCommandOutput) => void
  ): void;

  /**
   * @see {@link RevokeSessionGrantCommand}
   */
  revokeSessionGrant(
    args: RevokeSessionGrantCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<RevokeSessionGrantCommandOutput>;
  revokeSessionGrant(
    args: RevokeSessionGrantCommandInput,
    cb: (err: any, data?: RevokeSessionGrantCommandOutput) => void
  ): void;
  revokeSessionGrant(
    args: RevokeSessionGrantCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: RevokeSessionGrantCommandOutput) => void
  ): void;

  /**
   * @see {@link SetKillSwitchCommand}
   */
  setKillSwitch(
    args: SetKillSwitchCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<SetKillSwitchCommandOutput>;
  setKillSwitch(
    args: SetKillSwitchCommandInput,
    cb: (err: any, data?: SetKillSwitchCommandOutput) => void
  ): void;
  setKillSwitch(
    args: SetKillSwitchCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: SetKillSwitchCommandOutput) => void
  ): void;

  /**
   * @see {@link SetSessionExpiryCommand}
   */
  setSessionExpiry(
    args: SetSessionExpiryCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<SetSessionExpiryCommandOutput>;
  setSessionExpiry(
    args: SetSessionExpiryCommandInput,
    cb: (err: any, data?: SetSessionExpiryCommandOutput) => void
  ): void;
  setSessionExpiry(
    args: SetSessionExpiryCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: SetSessionExpiryCommandOutput) => void
  ): void;

  /**
   * @see {@link SetSessionServicesCommand}
   */
  setSessionServices(
    args: SetSessionServicesCommandInput,
    options?: ConsoleServiceRequestOptions
  ): Promise<SetSessionServicesCommandOutput>;
  setSessionServices(
    args: SetSessionServicesCommandInput,
    cb: (err: any, data?: SetSessionServicesCommandOutput) => void
  ): void;
  setSessionServices(
    args: SetSessionServicesCommandInput,
    options: ConsoleServiceRequestOptions,
    cb: (err: any, data?: SetSessionServicesCommandOutput) => void
  ): void;
}

/**
 * @public
 */
export class ConsoleService extends ConsoleServiceClient implements ConsoleService {}
createAggregatedClient(commands, ConsoleService);
