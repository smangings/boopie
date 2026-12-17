// smithy-typescript generated code
import { createAggregatedClient } from "@smithy/core/client";
import type { HttpHandlerOptions as __HttpHandlerOptions, MetricsRecorder as __MetricsRecorder } from "@smithy/types";

import { ApprovalServiceClient } from "./ApprovalServiceClient";
import {
  type ApproveRequestCommandInput,
  type ApproveRequestCommandOutput,
  ApproveRequestCommand,
} from "./commands/ApproveRequestCommand";
import {
  type DenyListAddCommandInput,
  type DenyListAddCommandOutput,
  DenyListAddCommand,
} from "./commands/DenyListAddCommand";
import {
  type DenyListRemoveCommandInput,
  type DenyListRemoveCommandOutput,
  DenyListRemoveCommand,
} from "./commands/DenyListRemoveCommand";
import {
  type DenyListRemovePskCommandInput,
  type DenyListRemovePskCommandOutput,
  DenyListRemovePskCommand,
} from "./commands/DenyListRemovePskCommand";
import {
  type DenyRequestCommandInput,
  type DenyRequestCommandOutput,
  DenyRequestCommand,
} from "./commands/DenyRequestCommand";
import { type GetHealthCommandInput, type GetHealthCommandOutput, GetHealthCommand } from "./commands/GetHealthCommand";
import { type GetIndexCommandInput, type GetIndexCommandOutput, GetIndexCommand } from "./commands/GetIndexCommand";
import {
  type GetRequestCommandInput,
  type GetRequestCommandOutput,
  GetRequestCommand,
} from "./commands/GetRequestCommand";
import {
  type RevokeWindowCommandInput,
  type RevokeWindowCommandOutput,
  RevokeWindowCommand,
} from "./commands/RevokeWindowCommand";

const commands = {
  ApproveRequestCommand,
  DenyListAddCommand,
  DenyListRemoveCommand,
  DenyListRemovePskCommand,
  DenyRequestCommand,
  GetHealthCommand,
  GetIndexCommand,
  GetRequestCommand,
  RevokeWindowCommand,
};

/**
 * @public
 */
export interface ApprovalServiceRequestOptions extends __HttpHandlerOptions {
  metricsRecorder?: __MetricsRecorder<unknown>;
}

export interface ApprovalService {
  /**
   * @see {@link ApproveRequestCommand}
   */
  approveRequest(
    args: ApproveRequestCommandInput,
    options?: ApprovalServiceRequestOptions
  ): Promise<ApproveRequestCommandOutput>;
  approveRequest(
    args: ApproveRequestCommandInput,
    cb: (err: any, data?: ApproveRequestCommandOutput) => void
  ): void;
  approveRequest(
    args: ApproveRequestCommandInput,
    options: ApprovalServiceRequestOptions,
    cb: (err: any, data?: ApproveRequestCommandOutput) => void
  ): void;

  /**
   * @see {@link DenyListAddCommand}
   */
  denyListAdd(
    args: DenyListAddCommandInput,
    options?: ApprovalServiceRequestOptions
  ): Promise<DenyListAddCommandOutput>;
  denyListAdd(
    args: DenyListAddCommandInput,
    cb: (err: any, data?: DenyListAddCommandOutput) => void
  ): void;
  denyListAdd(
    args: DenyListAddCommandInput,
    options: ApprovalServiceRequestOptions,
    cb: (err: any, data?: DenyListAddCommandOutput) => void
  ): void;

  /**
   * @see {@link DenyListRemoveCommand}
   */
  denyListRemove(
    args: DenyListRemoveCommandInput,
    options?: ApprovalServiceRequestOptions
  ): Promise<DenyListRemoveCommandOutput>;
  denyListRemove(
    args: DenyListRemoveCommandInput,
    cb: (err: any, data?: DenyListRemoveCommandOutput) => void
  ): void;
  denyListRemove(
    args: DenyListRemoveCommandInput,
    options: ApprovalServiceRequestOptions,
    cb: (err: any, data?: DenyListRemoveCommandOutput) => void
  ): void;

  /**
   * @see {@link DenyListRemovePskCommand}
   */
  denyListRemovePsk(
    args: DenyListRemovePskCommandInput,
    options?: ApprovalServiceRequestOptions
  ): Promise<DenyListRemovePskCommandOutput>;
  denyListRemovePsk(
    args: DenyListRemovePskCommandInput,
    cb: (err: any, data?: DenyListRemovePskCommandOutput) => void
  ): void;
  denyListRemovePsk(
    args: DenyListRemovePskCommandInput,
    options: ApprovalServiceRequestOptions,
    cb: (err: any, data?: DenyListRemovePskCommandOutput) => void
  ): void;

  /**
   * @see {@link DenyRequestCommand}
   */
  denyRequest(
    args: DenyRequestCommandInput,
    options?: ApprovalServiceRequestOptions
  ): Promise<DenyRequestCommandOutput>;
  denyRequest(
    args: DenyRequestCommandInput,
    cb: (err: any, data?: DenyRequestCommandOutput) => void
  ): void;
  denyRequest(
    args: DenyRequestCommandInput,
    options: ApprovalServiceRequestOptions,
    cb: (err: any, data?: DenyRequestCommandOutput) => void
  ): void;

  /**
   * @see {@link GetHealthCommand}
   */
  getHealth(): Promise<GetHealthCommandOutput>;
  getHealth(
    args: GetHealthCommandInput,
    options?: ApprovalServiceRequestOptions
  ): Promise<GetHealthCommandOutput>;
  getHealth(
    args: GetHealthCommandInput,
    cb: (err: any, data?: GetHealthCommandOutput) => void
  ): void;
  getHealth(
    args: GetHealthCommandInput,
    options: ApprovalServiceRequestOptions,
    cb: (err: any, data?: GetHealthCommandOutput) => void
  ): void;

  /**
   * @see {@link GetIndexCommand}
   */
  getIndex(): Promise<GetIndexCommandOutput>;
  getIndex(
    args: GetIndexCommandInput,
    options?: ApprovalServiceRequestOptions
  ): Promise<GetIndexCommandOutput>;
  getIndex(
    args: GetIndexCommandInput,
    cb: (err: any, data?: GetIndexCommandOutput) => void
  ): void;
  getIndex(
    args: GetIndexCommandInput,
    options: ApprovalServiceRequestOptions,
    cb: (err: any, data?: GetIndexCommandOutput) => void
  ): void;

  /**
   * @see {@link GetRequestCommand}
   */
  getRequest(
    args: GetRequestCommandInput,
    options?: ApprovalServiceRequestOptions
  ): Promise<GetRequestCommandOutput>;
  getRequest(
    args: GetRequestCommandInput,
    cb: (err: any, data?: GetRequestCommandOutput) => void
  ): void;
  getRequest(
    args: GetRequestCommandInput,
    options: ApprovalServiceRequestOptions,
    cb: (err: any, data?: GetRequestCommandOutput) => void
  ): void;

  /**
   * @see {@link RevokeWindowCommand}
   */
  revokeWindow(
    args: RevokeWindowCommandInput,
    options?: ApprovalServiceRequestOptions
  ): Promise<RevokeWindowCommandOutput>;
  revokeWindow(
    args: RevokeWindowCommandInput,
    cb: (err: any, data?: RevokeWindowCommandOutput) => void
  ): void;
  revokeWindow(
    args: RevokeWindowCommandInput,
    options: ApprovalServiceRequestOptions,
    cb: (err: any, data?: RevokeWindowCommandOutput) => void
  ): void;
}

/**
 * @public
 */
export class ApprovalService extends ApprovalServiceClient implements ApprovalService {}
createAggregatedClient(commands, ApprovalService);
