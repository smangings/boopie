// smithy-typescript generated code
import { Uint8ArrayBlobAdapter } from "@smithy/core/serde";
import type { MetadataBearer as __MetadataBearer } from "@smithy/types";

import { _ep0, _mw0, command } from "../commandBuilder";
import type { ListMachinesInput, ListMachinesOutput } from "../models/models_0";
import { ListMachines$ } from "../schemas/schemas_0";

/**
 * @public
 */
export type { __MetadataBearer };
/**
 * @public
 *
 * The input for {@link ListMachinesCommand}.
 */
export interface ListMachinesCommandInput extends ListMachinesInput {}
/**
 * @public
 */
export type ListMachinesCommandOutputType = Omit<ListMachinesOutput, "body"> & {
  body: Uint8ArrayBlobAdapter;
};

/**
 * @public
 *
 * The output of {@link ListMachinesCommand}.
 */
export interface ListMachinesCommandOutput extends ListMachinesCommandOutputType, __MetadataBearer {}

/**
 * @public
 *
 * @example
 * Use a bare-bones client and the command you need to make an API call.
 * ```javascript
 * import { ConsoleServiceClient, ListMachinesCommand } from "@boopie/console"; // ES Modules import
 * // const { ConsoleServiceClient, ListMachinesCommand } = require("@boopie/console"); // CommonJS import
 * // import type { ConsoleServiceClientConfig } from "@boopie/console";
 * const config = {}; // type is ConsoleServiceClientConfig
 * const client = new ConsoleServiceClient(config);
 * const input = {};
 * const command = new ListMachinesCommand(input);
 * const response = await client.send(command);
 * // { // ListMachinesOutput
 * //   body: new Uint8Array(), // required
 * // };
 *
 * ```
 *
 * @param ListMachinesCommandInput - {@link ListMachinesCommandInput}
 * @returns {@link ListMachinesCommandOutput}
 * @see {@link ListMachinesCommandInput} for command's `input` shape.
 * @see {@link ListMachinesCommandOutput} for command's `response` shape.
 * @see {@link ConsoleServiceClientResolvedConfig | config} for ConsoleServiceClient's `config` shape.
 *
 * @throws {@link ConsoleServiceServiceException}
 * <p>Base exception class for all service exceptions from ConsoleService service.</p>
 *
 *
 */
export class ListMachinesCommand extends command<ListMachinesCommandInput, ListMachinesCommandOutput>(
  _ep0,
  _mw0,
  "ListMachines",
  ListMachines$
) {
  /** @internal type navigation helper, not in runtime. */
  protected declare static __types: {
    api: {
      input: {};
      output: ListMachinesOutput;
    };
    sdk: {
      input: ListMachinesCommandInput;
      output: ListMachinesCommandOutput;
    };
  };
}
