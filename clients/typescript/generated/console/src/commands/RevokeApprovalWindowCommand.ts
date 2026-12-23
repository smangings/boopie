// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { BlobPayloadInputTypes, MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { RevokeApprovalWindowInput, RevokeApprovalWindowOutput } from "../models/models_0";
import { RevokeApprovalWindow$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 */
export type RevokeApprovalWindowCommandInputType = Omit<RevokeApprovalWindowInput, "form"> & {
  form: BlobPayloadInputTypes;
};

/**
 * @public
 *
 * The input for {@link RevokeApprovalWindowCommand}.
 */
export interface RevokeApprovalWindowCommandInput extends RevokeApprovalWindowCommandInputType {}
/**
 * @public
 */
export type RevokeApprovalWindowCommandOutputType = Omit<RevokeApprovalWindowOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link RevokeApprovalWindowCommand}.
 */
export interface RevokeApprovalWindowCommandOutput extends RevokeApprovalWindowCommandOutputType, __MetadataBearer {}

/**
 * Closes one approval window for the session before it ends. The form
 * names the service and, when the window is for one tool, the tool.
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, RevokeApprovalWindowCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, RevokeApprovalWindowCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = { // RevokeApprovalWindowInput
 *   id: "STRING_VALUE", // required
 *   form: new Uint8Array(), // e.g. Buffer.from("") or new TextEncoder().encode("")   // required
 * };
 * const command = new RevokeApprovalWindowCommand(input);
 * const response = await client.send(command);
 * // { // RevokeApprovalWindowOutput
 * //   location: "STRING_VALUE", // required
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param RevokeApprovalWindowCommandInput - {@link RevokeApprovalWindowCommandInput}
 * @returns {@link RevokeApprovalWindowCommandOutput}
 * @see {@link RevokeApprovalWindowCommandInput} for command's `input` shape.
 * @see {@link RevokeApprovalWindowCommandOutput} for command's `response` shape.
 * @see {@link ConsoleServiceClientResolvedConfig | config} for ConsoleServiceClient's `config` shape.
 *
 * @throws {@link Forbidden} (client fault)
 *
 * @throws {@link NotFound} (client fault)
 *
 * @throws {@link BadRequest} (client fault)
 *
 * @throws {@link InternalError} (server fault)
 *
 * @throws {@link ConsoleServiceServiceException}
 * <p>Base exception class for all service exceptions from ConsoleService service.</p>
 *
 *
 * @public
 */
export class RevokeApprovalWindowCommand extends command<RevokeApprovalWindowCommandInput, RevokeApprovalWindowCommandOutput>(
  _ep0,
  _mw0,
  "RevokeApprovalWindow",
  RevokeApprovalWindow$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: RevokeApprovalWindowInput;
      output: RevokeApprovalWindowOutput;
    };
    sdk: {
      input: RevokeApprovalWindowCommandInput;
      output: RevokeApprovalWindowCommandOutput;
    };
  };
}
