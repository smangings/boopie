// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { DenyListAddInput, DenyListAddOutput } from "../models/models_0";
import { DenyListAdd$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type DenyListAddCommandInputType = Omit<DenyListAddInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link DenyListAddCommand}.
 */
export interface DenyListAddCommandInput extends DenyListAddCommandInputType {}
/**
 * @public
 */
export type DenyListAddCommandOutputType = Omit<DenyListAddOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link DenyListAddCommand}.
 */
export interface DenyListAddCommandOutput extends DenyListAddCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ApprovalServiceClient, DenyListAddCommand } from "@boopie/approval"; // ES Modules import
 * // const { ApprovalServiceClient, DenyListAddCommand } = require("@boopie/approval"); // CommonJS import
 * // import type { ApprovalServiceClientConfig } from "@boopie/approval";
 * const config = {}; // type is ApprovalServiceClientConfig
 * const client = new ApprovalServiceClient(config);
 * const input = { // DenyListAddInput
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new DenyListAddCommand(input);
 * const response = await client.send(command);
 * // { // DenyListAddOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param DenyListAddCommandInput - {@link DenyListAddCommandInput}
 * @returns {@link DenyListAddCommandOutput}
 * @see {@link DenyListAddCommandInput} for command's `input` shape.
 * @see {@link DenyListAddCommandOutput} for command's `response` shape.
 * @see {@link ApprovalServiceClientResolvedConfig | config} for ApprovalServiceClient's `config` shape.
 *
 * @throws {@link Forbidden} (client fault)
 *
 * @throws {@link BadRequest} (client fault)
 *
 * @throws {@link InternalError} (server fault)
 *
 * @throws {@link ApprovalServiceServiceException}
 * <p>Base exception class for all service exceptions from ApprovalService service.</p>
 *
 *
 */
export class DenyListAddCommand extends command<DenyListAddCommandInput, DenyListAddCommandOutput>(
  _ep0,
  _mw0,
  "DenyListAdd",
  DenyListAdd$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: DenyListAddInput;
      output: DenyListAddOutput;
    };
    sdk: {
      input: DenyListAddCommandInput;
      output: DenyListAddCommandOutput;
    };
  };
}
