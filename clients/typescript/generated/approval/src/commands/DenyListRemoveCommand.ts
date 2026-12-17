// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { DenyListRemoveInput, DenyListRemoveOutput } from "../models/models_0";
import { DenyListRemove$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type DenyListRemoveCommandInputType = Omit<DenyListRemoveInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link DenyListRemoveCommand}.
 */
export interface DenyListRemoveCommandInput extends DenyListRemoveCommandInputType {}
/**
 * @public
 */
export type DenyListRemoveCommandOutputType = Omit<DenyListRemoveOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link DenyListRemoveCommand}.
 */
export interface DenyListRemoveCommandOutput extends DenyListRemoveCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ApprovalServiceClient, DenyListRemoveCommand } from "@boopie/approval"; // ES Modules import
 * // const { ApprovalServiceClient, DenyListRemoveCommand } = require("@boopie/approval"); // CommonJS import
 * // import type { ApprovalServiceClientConfig } from "@boopie/approval";
 * const config = {}; // type is ApprovalServiceClientConfig
 * const client = new ApprovalServiceClient(config);
 * const input = { // DenyListRemoveInput
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new DenyListRemoveCommand(input);
 * const response = await client.send(command);
 * // { // DenyListRemoveOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param DenyListRemoveCommandInput - {@link DenyListRemoveCommandInput}
 * @returns {@link DenyListRemoveCommandOutput}
 * @see {@link DenyListRemoveCommandInput} for command's `input` shape.
 * @see {@link DenyListRemoveCommandOutput} for command's `response` shape.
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
export class DenyListRemoveCommand extends command<DenyListRemoveCommandInput, DenyListRemoveCommandOutput>(
  _ep0,
  _mw0,
  "DenyListRemove",
  DenyListRemove$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: DenyListRemoveInput;
      output: DenyListRemoveOutput;
    };
    sdk: {
      input: DenyListRemoveCommandInput;
      output: DenyListRemoveCommandOutput;
    };
  };
}
