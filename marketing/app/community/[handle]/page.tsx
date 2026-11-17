import {HubLayout} from '../../hub-layout';
import {CreatorPage} from '../../public-community';
export default async function Creator({params}:{params:Promise<{handle:string}>}){const {handle}=await params;return <HubLayout><CreatorPage handle={handle}/></HubLayout>}
